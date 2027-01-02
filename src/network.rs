//! Network transport layer for x0x.
//!
//! This module provides x0x-specific wrappers around ant-quic's
//! P2P node, configured for optimal gossip network participation.
//!
//! ## Bootstrap Nodes
//!
//! The x0x network includes 4 default bootstrap nodes operated by Saorsa Labs.
//! These nodes provide:
//! - Initial peer discovery when joining the network
//! - NAT traversal assistance (coordinator/reflector roles)
//! - Rendezvous services for agent-to-agent connections
//!
//! Agents automatically connect to these bootstrap nodes
//! unless overridden with `AgentBuilder::with_network_config`.
//!
//! Default bootstrap nodes (each reachable on UDP/443 *and* UDP/5483 — ADR-0011):
//! - `142.93.199.50` - NYC, US (DigitalOcean)
//! - `147.182.234.192` - SFO, US (DigitalOcean)
//! - `152.42.210.67` - Singapore, SG (DigitalOcean)
//! - `170.64.176.102` - Sydney, AU (DigitalOcean)

use crate::connect::backoff::{
    ConnectedDialGuard, DeadPeerBackoff, DialCaller, LinkedPeers, DEAD_PEER_BACKOFF_FILE,
};
use crate::error::{NetworkError, NetworkResult};

mod churn;
use self::churn::ChurnCounters;
pub use self::churn::ChurnSnapshot;
/// #1964 request 5: transport bandwidth counters + rates (module docs
/// state exactly what is and is not metered).
pub mod bandwidth;
use self::bandwidth::{BandwidthCounters, BandwidthKind};
/// Outbound upload cap with protected control classes (`[network] max_upload_mbps`).
pub mod upload_cap;
use self::upload_cap::{UploadCap, UploadClass};
mod link;
/// Per-site upload budget sharing and single-promoter election (`[network] site_max_upload_mbps`).
pub mod site_budget;
use self::link::LinkNode;
mod stream;
pub use self::stream::{StreamRecv, StreamSend};
// W3-H (#1164): deterministic in-memory transport for the simulation
// harness. Test builds only (`#![cfg(test)]` inside the file); production
// `NetworkNode`s always run on QUIC.
pub(crate) mod sim;

use ant_quic::{
    bootstrap_cache::{CachedPeer, PeerCapabilities, PeerSource},
    Node, NodeConfig, TransportAddr,
};
use bytes::Bytes;
use saorsa_gossip_transport::{AuthenticatedSession, GossipStreamType};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, TryLockError};
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, mpsc, RwLock, Semaphore};
use tracing::{debug, error, info, warn};

/// Ant-quic PeerId type alias
type AntPeerId = ant_quic::PeerId;
/// Saorsa gossip PeerId type alias
type GossipPeerId = saorsa_gossip_types::PeerId;

/// The transport's ML-DSA signer, shared with hop-local pub-sub controls.
/// The upstream key type derives `Debug` over raw secret bytes, so keep it
/// behind a redacted wrapper when `NetworkNode` is formatted.
#[derive(Clone)]
struct TransportSigningKey(Arc<saorsa_gossip_identity::MlDsaKeyPair>);

impl std::fmt::Debug for TransportSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TransportSigningKey([redacted])")
    }
}

/// Refuse a signer that cannot authenticate as the actual adjacent QUIC peer.
fn bound_transport_signing_key(
    peer_id: AntPeerId,
    public_key: &ant_quic::MlDsaPublicKey,
    secret_key: &ant_quic::MlDsaSecretKey,
) -> NetworkResult<saorsa_gossip_identity::MlDsaKeyPair> {
    let signer = saorsa_gossip_identity::MlDsaKeyPair::from_keypair_bytes(
        public_key.as_bytes().to_vec(),
        secret_key.as_bytes().to_vec(),
    );
    if signer.peer_id().to_bytes() != peer_id.0 {
        return Err(NetworkError::NodeCreation(
            "pub-sub signer does not match transport peer ID".to_string(),
        ));
    }

    const BINDING_PROBE: &[u8] = b"x0x transport signer binding";
    let signature = signer
        .sign(BINDING_PROBE)
        .map_err(|e| NetworkError::NodeCreation(format!("pub-sub transport signer failed: {e}")))?;
    let valid = saorsa_gossip_identity::MlDsaKeyPair::verify(
        signer.public_key(),
        BINDING_PROBE,
        &signature,
    )
    .map_err(|e| NetworkError::NodeCreation(format!("pub-sub signer verification failed: {e}")))?;
    if !valid {
        return Err(NetworkError::NodeCreation(
            "pub-sub signer does not match transport public key".to_string(),
        ));
    }
    Ok(signer)
}

/// Module-private gossip frame queued between ant-quic receive and gossip dispatch.
///
/// `enqueued_at` is intentionally carried with each frame so diagnostics can
/// report queue dwell time. The wrapper never crosses the public API boundary.
/// `session` is the SG-authenticated provenance token stamped at the receive
/// boundary from the frame's *source* ant connection generation — never looked
/// up again after dequeue — so a frame queued on connection A cannot acquire
/// connection B's identity across a reconnect. Membership/Bulk frames carry
/// `None` (SG's legacy three-tuple projection).
#[derive(Debug)]
struct GossipPayload {
    peer_id: AntPeerId,
    data: Bytes,
    enqueued_at: Instant,
    session: Option<AuthenticatedSession>,
}

/// One retained live ant connection backing an SG session token.
///
/// The QUIC connection handle is retained so its stable id can never be
/// aliased by a replacement connection for the same peer: a new connection
/// has a different stable id and therefore must mint a new token.
struct SessionEntry {
    connection: SessionConnection,
    ant_generation: u64,
    token: AuthenticatedSession,
    last_used: Instant,
}

/// The backend connection a session token is bound to: the live QUIC
/// connection in production, or a W3-H simulated link generation in test
/// builds. The registry rules (reuse while the same live connection is
/// current, mint on replacement, evict closed then LRU) are identical for
/// both.
enum SessionConnection {
    Quic(ant_quic::high_level::Connection),
    #[cfg(test)]
    Sim(sim::SimConnection),
}

impl SessionConnection {
    fn stable_id(&self) -> usize {
        match self {
            Self::Quic(connection) => connection.stable_id(),
            #[cfg(test)]
            Self::Sim(connection) => connection.stable_id(),
        }
    }

    /// The connection's current remote UDP address (#1112): the address
    /// the guards compare against rejected and pinned seed addresses —
    /// the winner-map view, which does not depend on the
    /// `connected_peers()` metadata a freshly materialized internal
    /// connection may not have registered yet.
    fn remote_address(&self) -> Option<SocketAddr> {
        match self {
            Self::Quic(connection) => Some(connection.remote_address()),
            #[cfg(test)]
            Self::Sim(connection) => Some(connection.remote_address()),
        }
    }

    fn is_closed(&self) -> bool {
        match self {
            Self::Quic(connection) => connection.close_reason().is_some(),
            #[cfg(test)]
            Self::Sim(connection) => connection.is_closed(),
        }
    }
}

/// Bounded per-peer registry of live authenticated sessions.
///
/// `next` mints process-unique SG token generations; it is unrelated to ant's
/// connection generation namespace stored alongside in each entry.
///
/// `teardown` is the node's teardown token (#1262). Once it is cancelled the
/// registry resolves no session and accepts no insert (#1277). The check
/// runs under the registry lock, which the teardown clear also takes, and
/// the coordinator cancels the token before the teardown worker starts. So
/// an insert either precedes the clear (and the clear removes it) or sees
/// the cancelled token and is refused: no entry can follow the clear.
struct AuthenticatedSessions {
    next: u64,
    peers: HashMap<AntPeerId, SessionEntry>,
    teardown: tokio_util::sync::CancellationToken,
}

impl AuthenticatedSessions {
    fn new(teardown: tokio_util::sync::CancellationToken) -> Self {
        Self {
            next: 0,
            peers: HashMap::new(),
            teardown,
        }
    }

    /// Whether network teardown has started. Callers hold the registry lock.
    fn closed(&self) -> bool {
        self.teardown.is_cancelled()
    }
}

/// Drop every retained session handle. Network teardown calls this before
/// and after the transport shutdown (#1277).
fn clear_session_registry(registry: &Mutex<AuthenticatedSessions>) {
    registry
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .peers
        .clear();
}

/// ant-quic stamps constrained/non-QUIC ingress with this sentinel.
const STALE_GENERATION_SENTINEL: u64 = u64::MAX;

fn source_generation_matches(source: u64, current: Option<u64>) -> bool {
    source != STALE_GENERATION_SENTINEL && current == Some(source)
}

/// Resolve the SG token for a frame whose ant source generation is `source`.
///
/// Requires the source to be a non-sentinel generation that is still the
/// peer's current generation both before and after registry resolution, and
/// the registry entry to have been minted for exactly that generation. Any
/// mismatch — reconnect between receive and enqueue, stale pre-auth data,
/// unknown or evicted registry entry — yields `None` (unauthenticated
/// provenance), never a relabel of the dequeued frame.
fn stamped_receive_session(
    source: u64,
    before: Option<u64>,
    registered: Option<(u64, AuthenticatedSession)>,
    after: Option<u64>,
) -> Option<AuthenticatedSession> {
    if !source_generation_matches(source, before) || !source_generation_matches(source, after) {
        return None;
    }
    registered.and_then(|(generation, session)| (generation == source).then_some(session))
}

/// Post-`open_uni` admission for a guarded gossip egress frame.
///
/// Runs synchronously after ant-quic has allocated the stream on the pinned
/// generation. Every precondition — exact generation, unchanged live SG
/// token, unsuppressed peer, cleared gossip plane — must still hold before
/// SG's own `admit` callback is allowed to produce bytes; only then is the
/// stream-type byte prepended. A refusal returns an error and ant-quic
/// admits zero bytes without reconnect fallback.
fn frame_guarded_admission(
    stream_type: GossipStreamType,
    expected_generation: u64,
    actual_generation: u64,
    expected_session: AuthenticatedSession,
    current_session: Option<(u64, AuthenticatedSession)>,
    policy_allows: bool,
    admit: &saorsa_gossip_transport::SessionAdmission,
) -> Result<Vec<u8>, ant_quic::EndpointError> {
    if actual_generation != expected_generation
        || current_session != Some((expected_generation, expected_session))
    {
        return Err(ant_quic::EndpointError::Connection(
            "authenticated session changed while queued".to_owned(),
        ));
    }
    if !policy_allows {
        return Err(ant_quic::EndpointError::Connection(
            "gossip plane policy refuses guarded send".to_owned(),
        ));
    }
    let data = admit(expected_session)
        .map_err(|error| ant_quic::EndpointError::Connection(error.to_string()))?;
    let mut framed = Vec::with_capacity(1 + data.len());
    framed.push(stream_type.to_byte());
    framed.extend_from_slice(&data);
    Ok(framed)
}

impl std::fmt::Debug for AuthenticatedSessions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Connection handles are not meaningfully printable; report the
        // bounded registry shape only.
        f.debug_struct("AuthenticatedSessions")
            .field("next", &self.next)
            .field("live_entries", &self.peers.len())
            .field("closed", &self.closed())
            .finish()
    }
}

/// Default port for x0x nodes (when specified).
/// Default QUIC port: 5483 (LIVE on a phone keypad).
pub const DEFAULT_PORT: u16 = 5483;

/// Default health/metrics port.
pub const DEFAULT_METRICS_PORT: u16 = 12600;

/// Default maximum connections.
pub const DEFAULT_MAX_CONNECTIONS: u32 = 32;

/// Default connection timeout.
pub const DEFAULT_CONNECTION_TIMEOUT: Duration = Duration::from_secs(30);

/// Default stats collection interval.
pub const DEFAULT_STATS_INTERVAL: Duration = Duration::from_secs(60);

/// Default age after which an idle pooled QUIC connection is evicted.
const CONNECTION_POOL_IDLE_EVICT_AFTER: Duration = Duration::from_secs(300);

/// Default interval for background connection-pool eviction.
const CONNECTION_POOL_EVICTION_INTERVAL: Duration = Duration::from_secs(60);

/// Idle application-data gap after which a peer is probed before reuse.
///
/// QUIC keep-alives are transport-level, but the launch soak showed peers can
/// remain listed as connected after long quiet periods while the next
/// application send stalls. Probe before the first post-idle send so stale UDP
/// paths are repaired before the caller's delivery timeout is spent.
const PRE_SEND_LIVENESS_IDLE_THRESHOLD: Duration = Duration::from_secs(20);

/// Probe budget for the pre-send liveness check.
const PRE_SEND_LIVENESS_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Reconnect budget used after a failed pre-send probe.
const PRE_SEND_RECONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// Age at which one direction of a connected peer is stale (#1419).
///
/// The peer is one-sided when this direction is stale and the other
/// direction on that same peer is still within [`ONE_SIDED_FLOWING`].
/// ant-quic 0.27.61 records application data only, so a quiet peer can
/// show a large age on both directions. Such a peer is a liveness-probe
/// candidate in [`NetworkNode::resolve_one_sided_peers`] while other
/// sampled peers have traffic; the probe, not the age, decides.
pub(crate) const ONE_SIDED_STALE: Duration = Duration::from_secs(60);

/// Age at which one direction of the same peer still counts as fresh.
pub(crate) const ONE_SIDED_FLOWING: Duration = Duration::from_secs(10);

/// Wait after one re-dial before a one-sided peer may be dialled again.
const ONE_SIDED_REDIAL_BACKOFF: Duration = Duration::from_secs(60);

/// Bound on one one-sided re-dial (disconnect plus dial).
const ONE_SIDED_REDIAL_TIMEOUT: Duration = Duration::from_secs(3);

/// Bound on the liveness probe that decides a both-directions-stale peer
/// (#1419). The probe succeeds quickly on a quiet link; only a broken
/// link spends this budget. Three seconds leave room for a relayed path
/// and still fit inside the 5 s health-refresher tick.
const ONE_SIDED_PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// Outer bound around one both-stale probe (#1419). ant-quic's own bound
/// starts at the reply wait, so the send before it needs this second
/// bound. It is one second longer, so ant-quic's own verdict decides
/// whenever it can.
const ONE_SIDED_PROBE_OUTER_TIMEOUT: Duration = Duration::from_secs(4);

/// How many both-stale liveness probes one health tick may start (#1419).
/// Two, inside ant-quic's endpoint-wide budget of four probe slots, so
/// other probe callers keep headroom. The budget counts flights still
/// running from earlier ticks, so a stalled probe reduces the next
/// tick's new probes until it ends. Candidates beyond the cap keep their
/// turn on the next tick.
const ONE_SIDED_PROBES_PER_TICK: usize = 2;

/// Send and receive ages for one connected peer (#1419).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LinkTrafficAge {
    pub sent_ago: Option<Duration>,
    pub received_ago: Option<Duration>,
}

impl LinkTrafficAge {
    /// One direction is stale and the other direction on this peer is fresh.
    fn one_sided(self) -> bool {
        let send_stale = direction_stale(self.sent_ago);
        let send_fresh = direction_flowing(self.sent_ago);
        let recv_stale = direction_stale(self.received_ago);
        let recv_fresh = direction_flowing(self.received_ago);
        (send_stale && recv_fresh) || (recv_stale && send_fresh)
    }

    /// Both directions on this peer are stale.
    ///
    /// Ages alone cannot tell this quiet link from a broken one (#1419):
    /// ant-quic records application data only, so a healthy idle pair and
    /// a superseded link look the same. The liveness probe in
    /// [`NetworkNode::resolve_one_sided_peers`] decides between them.
    fn both_directions_stale(self) -> bool {
        direction_stale(self.sent_ago) && direction_stale(self.received_ago)
    }

    /// At least one direction on this peer is fresh.
    fn fresh_direction(self) -> bool {
        direction_flowing(self.sent_ago) || direction_flowing(self.received_ago)
    }
}

fn direction_stale(age: Option<Duration>) -> bool {
    age.is_some_and(|age| age >= ONE_SIDED_STALE)
}

fn direction_flowing(age: Option<Duration>) -> bool {
    age.is_some_and(|age| age <= ONE_SIDED_FLOWING)
}

/// Indexes of peers where one direction is stale and the other is fresh.
///
/// A quiet peer, with both directions stale or both missing, is not included.
/// Traffic on a different peer does not select this one.
pub(crate) fn one_sided_link_indexes(ages: &[LinkTrafficAge]) -> Vec<usize> {
    ages.iter()
        .enumerate()
        .filter(|(_, age)| age.one_sided())
        .map(|(index, _)| index)
        .collect()
}

/// One connected peer and the ages the one-sided check reads (#1419).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LinkAgeSample {
    pub peer: AntPeerId,
    pub age: LinkTrafficAge,
}

/// Peers whose link is one-sided, in sample order.
pub(crate) fn one_sided_peer_ids_from(samples: &[LinkAgeSample]) -> Vec<AntPeerId> {
    let ages: Vec<LinkTrafficAge> = samples.iter().map(|sample| sample.age).collect();
    one_sided_link_indexes(&ages)
        .into_iter()
        .map(|index| samples[index].peer)
        .collect()
}

/// Indexes of peers whose two directions are both stale while another
/// sampled peer still has fresh traffic (#1419).
///
/// These peers are candidates for the liveness probe in
/// [`NetworkNode::resolve_one_sided_peers`], not one-sided by their ages
/// alone: a quiet link and a broken link share this shape. A node whose
/// every peer is quiet selects nobody, so its quiet peers stay up. A peer
/// in `probe_fresh`, one this node probed inside the probe-fresh window
/// without a live broken-link verdict — successful or inconclusive — does
/// not count as the flowing peer, so probing cannot bootstrap probing on a
/// quiet node.
pub(crate) fn both_stale_candidate_indexes(
    samples: &[LinkAgeSample],
    probe_fresh: &std::collections::HashSet<AntPeerId>,
) -> Vec<usize> {
    samples
        .iter()
        .enumerate()
        .filter(|(index, sample)| {
            sample.age.both_directions_stale()
                && samples.iter().enumerate().any(|(other, other_sample)| {
                    other != *index
                        && other_sample.age.fresh_direction()
                        && !probe_fresh.contains(&other_sample.peer)
                })
        })
        .map(|(index, _)| index)
        .collect()
}

/// Whether a sample's one-sided shape was made by this node's own probe
/// send (#1419): the probe ran inside the redial window, the send
/// direction is fresh and the receive direction is stale.
///
/// ant-quic records the probe envelope's send as peer activity, which is
/// exactly the immediate rule's shape. While the probe cooldown is live,
/// that shape is this node's own send, not peer traffic, so the
/// immediate rule must not act on it: an inconclusive probe must not
/// degrade or re-dial through the back door, and a confirming probe
/// keeps its own verdict window.
///
/// Accepted limit: after an inconclusive probe, that send stamp can hide
/// a real one-sided shape for up to the rest of the 60 s window, because
/// the shape is read as the probe's, not the link's.
fn probe_made_one_sided(sample: &LinkAgeSample, entry: &OneSidedRepair, now: Instant) -> bool {
    entry
        .both_stale_probe_at
        .is_some_and(|at| now.saturating_duration_since(at) < ONE_SIDED_REDIAL_BACKOFF)
        && sample.age.one_sided()
        && direction_flowing(sample.age.sent_ago)
        && direction_stale(sample.age.received_ago)
}

/// The immediate same-peer rule's peers, minus the shapes this node's own
/// probes made (#1419).
fn immediate_one_sided_peer_ids(
    samples: &[LinkAgeSample],
    map: &HashMap<AntPeerId, OneSidedRepair>,
    now: Instant,
) -> Vec<AntPeerId> {
    one_sided_peer_ids_from(samples)
        .into_iter()
        .filter(|peer| {
            !samples.iter().any(|sample| {
                sample.peer == *peer
                    && map
                        .get(peer)
                        .is_some_and(|entry| probe_made_one_sided(sample, entry, now))
            })
        })
        .collect()
}

/// Order one tick's both-stale probe list (#1419): never-probed peers
/// first, then the longest since their last probe. The per-tick cap then
/// cannot starve the tail of a large quiet set. The sort is stable, so
/// peers with the same key keep sample order.
fn order_one_sided_probes(to_probe: &mut [AntPeerId], probe_ats: &HashMap<AntPeerId, Instant>) {
    to_probe.sort_by(|a, b| match (probe_ats.get(a), probe_ats.get(b)) {
        (None, None) => std::cmp::Ordering::Equal,
        (None, Some(_)) => std::cmp::Ordering::Less,
        (Some(_), None) => std::cmp::Ordering::Greater,
        (Some(x), Some(y)) => x.cmp(y),
    });
}

/// Whether a failed liveness probe is evidence that the link itself is
/// broken (#1419).
///
/// Only outcomes that name the link count: the probe timed out with no
/// answer, or the connection closed because the transport superseded it
/// or cleaned up its lifecycle. A clean close by the peer — a restart or
/// a deliberate drop — does not confirm, so it neither degrades nor
/// re-dials. A generic send error is not counted, because ant-quic
/// also uses it for local failures. A busy endpoint (`ProbeOverBudget`),
/// a shutdown, a peer that left the table, and a peer without probe
/// support are inconclusive. An inconclusive peer is neither degraded
/// nor re-dialled on that evidence; the probe runs again after the
/// window.
/// A pre-send liveness probe error that is no evidence the link is dead
/// (#1419). Such an outcome must not refresh the connection: the send
/// itself decides. Only `ProbeOverBudget` qualifies — the 31 Oct ruling:
/// a busy endpoint is no evidence.
fn pre_send_probe_error_is_inconclusive(error: &ant_quic::NodeError) -> bool {
    matches!(
        error,
        ant_quic::NodeError::Endpoint(ant_quic::EndpointError::ProbeOverBudget)
    )
}

fn one_sided_probe_confirms_broken(error: &ant_quic::NodeError) -> bool {
    matches!(
        error,
        ant_quic::NodeError::Endpoint(
            ant_quic::EndpointError::ProbeTimeout
                | ant_quic::EndpointError::ConnectionClosed {
                    reason: ant_quic::ConnectionCloseReason::Superseded
                        | ant_quic::ConnectionCloseReason::LifecycleCleanup
                },
        )
    )
}

/// Record one both-stale probe outcome (#1419).
///
/// The probe timestamp always moves, so the probe cooldown restarts. A
/// failure that names the link confirms and stamps the confirmation. A
/// success clears both. An inconclusive outcome moves only the probe
/// timestamp: it extends no confirmation, so a peer is never degraded or
/// re-dialled on inconclusive evidence alone.
fn apply_one_sided_probe(
    entry: &mut OneSidedRepair,
    now: Instant,
    result: &Result<std::time::Duration, ant_quic::NodeError>,
) {
    entry.both_stale_probe_at = Some(now);
    match result {
        Ok(_) => {
            entry.both_stale_confirmed = false;
            entry.both_stale_confirmed_at = None;
        }
        Err(error) if one_sided_probe_confirms_broken(error) => {
            entry.both_stale_confirmed = true;
            entry.both_stale_confirmed_at = Some(now);
        }
        Err(_) => {}
    }
}

/// One re-dial episode for a peer that is one-sided (#1419).
#[derive(Debug, Default)]
struct OneSidedRepair {
    last_attempt: Option<Instant>,
    warned: bool,
    /// When the last both-directions-stale liveness probe ran. A probe
    /// inside the window is not repeated.
    both_stale_probe_at: Option<Instant>,
    /// Whether the last probe that produced a verdict named the link
    /// broken, and when. Listing and repair need the confirmation inside
    /// the window; an inconclusive probe extends nothing.
    both_stale_confirmed: bool,
    both_stale_confirmed_at: Option<Instant>,
    /// Scheduler attempt armed across the discovery-cache wait and both
    /// dials. A repair claim cancels it so that attempt cannot also dial.
    scheduler_cancel: Option<tokio_util::sync::CancellationToken>,
}

/// A both-stale confirmation counts only inside its window (#1419). The
/// verdict expires with [`ONE_SIDED_REDIAL_BACKOFF`], so a stale flag an
/// inconclusive probe left in place never lists, degrades or re-dials a
/// peer on its own.
fn confirmed_inside_window(entry: &OneSidedRepair, now: Instant) -> bool {
    entry.both_stale_confirmed
        && entry
            .both_stale_confirmed_at
            .is_some_and(|at| now.saturating_duration_since(at) < ONE_SIDED_REDIAL_BACKOFF)
}

/// Keep backoff and the warning unless the peer's own link has recovered.
///
/// A sample that omits the peer is not recovery. The timestamp stays through
/// [`ONE_SIDED_REDIAL_BACKOFF`]. Recovery means the peer still carries
/// traffic: a sample with a fresh direction. Such a sample clears the
/// warning and the probe confirmation. A quiet sample clears the warning
/// only when no live probe confirmation says the link is broken, so a
/// confirmed peer warns once per episode. The backoff timestamp still
/// blocks a dial inside the window. An entry with a probe inside the
/// window is kept for its cooldown, even when it confirms nothing. A peer
/// is re-dialled only while a confirming probe sits inside the window.
fn plan_one_sided_repairs(
    map: &mut HashMap<AntPeerId, OneSidedRepair>,
    samples: &[LinkAgeSample],
    now: Instant,
) -> Vec<AntPeerId> {
    for sample in samples {
        if let Some(entry) = map.get_mut(&sample.peer) {
            if sample.age.one_sided() {
                // A fresh direction ends the both-stale episode. The
                // immediate rule owns the peer, so its WARN must not say
                // both directions are idle. A shape this node's own probe
                // made is different: the probe's send is the only fresh
                // direction, and a probe that named the link broken keeps
                // its verdict for its window.
                if !probe_made_one_sided(sample, entry, now) {
                    entry.both_stale_confirmed = false;
                    entry.both_stale_confirmed_at = None;
                }
                continue;
            }
            if sample.age.fresh_direction() || !entry.both_stale_confirmed {
                entry.warned = false;
            }
            if sample.age.fresh_direction() {
                entry.both_stale_confirmed = false;
                entry.both_stale_confirmed_at = None;
            }
        }
    }
    map.retain(|peer, entry| {
        let in_backoff = entry
            .last_attempt
            .is_some_and(|at| now.saturating_duration_since(at) < ONE_SIDED_REDIAL_BACKOFF);
        let still_one_sided = samples
            .iter()
            .any(|sample| sample.peer == *peer && sample.age.one_sided());
        let still_confirmed = confirmed_inside_window(entry, now)
            && samples
                .iter()
                .any(|sample| sample.peer == *peer && sample.age.both_directions_stale());
        let probe_cooldown = entry
            .both_stale_probe_at
            .is_some_and(|at| now.saturating_duration_since(at) < ONE_SIDED_REDIAL_BACKOFF);
        in_backoff || still_one_sided || still_confirmed || probe_cooldown
    });
    let mut peers = immediate_one_sided_peer_ids(samples, map, now);
    peers.extend(samples.iter().filter_map(|sample| {
        // A failed probe's own send stamp can mask the
        // both-directions-stale shape for up to its window. The receive
        // direction cannot be made fresh by this node's own probe, so a
        // stale receive with a live confirmation keeps the peer planned
        // (#1419).
        if !sample.age.both_directions_stale() && !direction_stale(sample.age.received_ago) {
            return None;
        }
        let entry = map.get(&sample.peer)?;
        confirmed_inside_window(entry, now).then_some(sample.peer)
    }));
    peers.sort_unstable();
    peers.dedup();
    peers
}

/// Minimum interval between successful app-level liveness checks for a peer.
const PRE_SEND_LIVENESS_COOLDOWN: Duration = Duration::from_secs(60);

/// Bound for lazy liveness bookkeeping in long-lived daemons.
const LIVENESS_STATE_MAX_PEERS: usize = 1024;

/// Maximum concurrent lazy liveness repairs per daemon.
const MAX_CONCURRENT_LIVENESS_REPAIRS: usize = 16;

/// Capacity for the PubSub inbound gossip channel.
const GOSSIP_PUBSUB_RECV_CAPACITY: usize = 10_000;
/// Capacity for low-volume control-style inbound gossip channels.
const GOSSIP_CONTROL_RECV_CAPACITY: usize = 4_000;

/// Bound for one Membership-lane egress send (#1395, from #288).
///
/// HyParView/SWIM membership handlers answer every inbound frame with
/// egress (Ping → Ack, Join → ForwardJoin fan-out) and saorsa-gossip
/// awaits that send raw — only the pubsub lane wraps its per-peer sends
/// in a timeout. The send parks in `open_uni()` when the remote stops
/// returning uni-stream credit (its recv queue undrained: the transport
/// still ACKs, so the connection looks healthy while the app is not
/// reading), and the 5 s membership watchdog then cancels the handler
/// mid-protocol. The 2026-07-30 fleet evidence (#288) is exactly that
/// signature — `bytes=2` frames at `elapsed_ms=5001`, two stalled peers
/// pinning all four dispatcher workers, 0.29–2.21% of membership frames
/// timed out — and the #1395 loopback repro measures a 100% lane timeout
/// ratio against one stalled remote on an otherwise idle host.
///
/// 1 s bounds the dominant single-send handlers (Ping/Ack/NeighborReply)
/// well inside the watchdog; a Join fan-out to a fully stalled active
/// view (up to 12 sequential sends) can still reach it, but each send
/// has by then completed or failed cleanly instead of parking forever.
/// A timed-out send returns `SendFailed`, not `PeerNotConnected`: the
/// connection is live, and eviction belongs to SWIM's suspect→dead path.
const MEMBERSHIP_EGRESS_SEND_BOUND: Duration = Duration::from_secs(1);

/// Maximum allowed size for bincode deserialization of untrusted network input.
///
/// Prevents memory exhaustion from crafted payloads with large length prefixes.
/// Bincode 1.x eagerly allocates based on length prefixes before reading data.
pub const MAX_MESSAGE_DESERIALIZE_SIZE: u64 = 4 * 1024 * 1024;

/// Default bootstrap nodes for the x0x network.
///
/// These are Saorsa Labs VPS nodes running x0xd with coordinator/reflector
/// roles. They form a globally distributed mesh providing bootstrap, NAT traversal,
/// and rendezvous services.
///
/// Each node runs two listeners (ADR-0011): a root instance on `[::]:443` and
/// the original on `[::]:5483` (both dual-stack: accept IPv4 and IPv6).
/// IPv6 addresses are included for nodes that have global IPv6 connectivity.
///
/// Locations:
/// - `142.93.199.50` / `2604:a880:400:d1:0:3:7db3:f001` — NYC, US (DigitalOcean)
/// - `147.182.234.192` / `2604:a880:4:1d0:0:1:6ba1:f000` — SFO, US (DigitalOcean)
/// - `152.42.210.67` / `2400:6180:0:d2:0:2:d30b:d000` — Singapore, SG (DigitalOcean)
/// - `170.64.176.102` / `2400:6180:10:200::ba69:b000` — Sydney, AU (DigitalOcean)
///
/// The Helsinki and Nuremberg (Hetzner) hosts were removed on 19 Nov 2026
/// (#2094): that hosting account is closed and their addresses may now
/// belong to other people.
///
/// Agents can override these by calling `AgentBuilder::with_network_config`
/// with a custom [`NetworkConfig`] containing different bootstrap nodes.
///
/// X0X-0038 (SOTA-Borrow Phase A): once the connection pipeline routes
/// resolution through `ant_quic::LookupRegistry`, this list becomes the
/// payload for an `ant_quic::HardcodedLookup` registered alongside the
/// `BootstrapCacheLookup` and `MdnsLookup`. The trait + registry are already
/// shipped in ant-quic; rewiring `Endpoint::connect` is intentionally out of
/// scope for X0X-0038 (per the SOTA-Borrow plan: "Don't yet rip out direct
/// mDNS / bootstrap-cache callers in p2p_endpoint.rs").
///
/// ## Dual port: UDP/443 and UDP/5483 (ADR-0011)
///
/// Each bootstrap VPS runs **two** `x0xd` listeners: a dedicated root-run
/// instance bound to UDP/443 *and* the original instance on UDP/5483. The
/// `:443` entries are listed first because that destination port traverses
/// full-tunnel VPNs (Cloudflare WARP), corporate/hotel/CGNAT, and mobile
/// carrier networks that carry mainstream HTTP/3 (UDP/443) cleanly but
/// throttle or drop arbitrary high UDP ports like 5483. Dialing a low
/// *destination* port is unprivileged (ephemeral high source port), so
/// clients never need elevation. Both ports are dialed in parallel;
/// the `:5483` entries are retained
/// for backward compatibility with pre-ADR-0011 clients and unrestricted
/// networks. Identity is key-based, so the two listeners on a host are simply
/// distinct seed hints (see [[0001-bootstrap-peers-are-seed-hints-only]]).
///
/// MTU caveat: UDP/443 mitigates port throttling/DPI but does not raise a
/// path's MTU. A path that cannot carry QUIC's 1200-byte Initial cannot run
/// QUIC on any port.
///
/// ## Seed identity pinning (issue #1112)
///
/// The crate-private `SEED_PEER_ID_PINS` table pins a seed address's
/// expected PeerIds. A dial that a pinned address answers with a PeerId
/// outside the pin set is a failed hint: dropped, never a trust anchor
/// (see `seed_pin_check`; the enforcement seam is
/// `NetworkNode::connect_addr_with_origin`, and the join paths re-check
/// the verdict on every tier). An empty pin set keeps trust-on-first-use
/// for that hint, exactly as before #1112. The pin set is per address,
/// never per host: the two listeners on one host are separate `x0xd`
/// instances with separate machine keys, and a key rotation pins old and
/// new PeerIds together for the overlap window. The rotation policy
/// lives in `docs/trust-and-connectivity.md`.
pub const DEFAULT_BOOTSTRAP_PEERS: &[&str] = &[
    // ── UDP/443 (preferred; traverses WARP / full-tunnel VPN / CGNAT / DPI) ──
    // IPv4
    "142.93.199.50:443",   // NYC
    "147.182.234.192:443", // SFO
    "152.42.210.67:443",   // Singapore
    "170.64.176.102:443",  // Sydney
    // IPv6
    "[2604:a880:400:d1:0:3:7db3:f001]:443", // NYC
    "[2604:a880:4:1d0:0:1:6ba1:f000]:443",  // SFO
    "[2400:6180:0:d2:0:2:d30b:d000]:443",   // Singapore
    "[2400:6180:10:200::ba69:b000]:443",    // Sydney
    // ── UDP/5483 (original; backward-compatible with pre-ADR-0011 clients) ──
    // IPv4
    "142.93.199.50:5483",   // NYC
    "147.182.234.192:5483", // SFO
    "152.42.210.67:5483",   // Singapore
    "170.64.176.102:5483",  // Sydney
    // IPv6
    "[2604:a880:400:d1:0:3:7db3:f001]:5483", // NYC
    "[2604:a880:4:1d0:0:1:6ba1:f000]:5483",  // SFO
    "[2400:6180:0:d2:0:2:d30b:d000]:5483",   // Singapore
    "[2400:6180:10:200::ba69:b000]:5483",    // Sydney
];

/// One pinned seed identity row (issue #1112).
///
/// `addr` is the exact seed `"ip:port"` string from
/// [`DEFAULT_BOOTSTRAP_PEERS`]. `expected_peer_ids` is that seed's pinned
/// machine identity set: a join dial that this address answers with a
/// PeerId outside the set is a failed hint — dropped, never a trust
/// anchor. An empty set keeps trust-on-first-use for the hint, as before
/// #1112. A key rotation pins the old and the new PeerId together for the
/// overlap window, so a pin is a set, not a single id. The table is kept
/// separate from the address list so the list's public type is unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SeedPeerPin {
    /// Seed socket address, byte-identical to its DEFAULT_BOOTSTRAP_PEERS row.
    pub(crate) addr: &'static str,
    /// Pinned expected PeerIds for `addr`; empty = TOFU hint.
    pub(crate) expected_peer_ids: &'static [&'static [u8; 32]],
}

/// Compiled-in seed PeerId pins (issue #1112), filled 23 Oct 2026 from
/// live-verified production keys (a fresh ephemeral handshake probe on
/// 22 Oct, ant-quic 0.27.61 `peer_connected`, or a live direct session on
/// a production daemon at that exact address, 22–23 Oct); the `:5483`
/// ids also match the April 2026 v0.19.0 sustained-watch captures. Since
/// #2094 (19 Nov 2026) removed the two Hetzner hosts, every one of the 16
/// seed addresses is pinned: no seed row is trust-on-first-use. A row's
/// set carries more than one id only across a key rotation (the overlap
/// window); the rotation policy lives in `docs/trust-and-connectivity.md`.
// One identity per host LISTENER: the :443 and :5483 instances on a host
// hold separate machine keys, while the IPv4 and IPv6 addresses of the
// same listener answer with the same PeerId.
const SEED_ID_NYC_443: [u8; 32] = [
    0x57, 0x55, 0x30, 0x26, 0xdb, 0x95, 0x18, 0xeb, 0xfd, 0x4e, 0x07, 0x73, 0x6b, 0x94, 0x7a, 0x12,
    0x61, 0x72, 0xd6, 0xf2, 0x0e, 0xda, 0xf3, 0xdb, 0xe3, 0x79, 0xf6, 0x7f, 0xdf, 0x67, 0xc4, 0x22,
];
const SEED_ID_SFO_443: [u8; 32] = [
    0xd5, 0x2e, 0x23, 0xd0, 0xae, 0x49, 0x42, 0xd3, 0x9c, 0x14, 0xb4, 0x6d, 0x50, 0x80, 0x23, 0x1e,
    0x5f, 0x84, 0xfb, 0x08, 0x9d, 0x40, 0xb8, 0xc1, 0x86, 0xd8, 0x21, 0xf2, 0x3f, 0x9d, 0x6c, 0xe3,
];
const SEED_ID_SGP_443: [u8; 32] = [
    0x3d, 0x51, 0x59, 0x50, 0xad, 0x61, 0x0e, 0xfe, 0x75, 0xfa, 0x3f, 0x79, 0x14, 0x62, 0x92, 0x65,
    0x55, 0x36, 0xd7, 0x08, 0xe7, 0xd5, 0x2b, 0x78, 0xc9, 0x50, 0x74, 0xa7, 0x4e, 0x7b, 0xc5, 0x68,
];
const SEED_ID_SYD_443: [u8; 32] = [
    0xcd, 0x5b, 0xad, 0xfb, 0x86, 0xc1, 0xed, 0xd0, 0xbe, 0xb6, 0x63, 0x0a, 0xe4, 0x12, 0x8c, 0x96,
    0xff, 0x5b, 0x1c, 0x23, 0x65, 0x9f, 0xd8, 0xb3, 0xd2, 0x1c, 0x48, 0xf0, 0x27, 0x3a, 0x91, 0x73,
];
const SEED_ID_NYC_5483: [u8; 32] = [
    0x0b, 0x7b, 0xb5, 0xa3, 0xb9, 0x95, 0x1f, 0x8a, 0x63, 0x01, 0xbe, 0xbc, 0xc4, 0x99, 0xb1, 0xac,
    0x2d, 0xbd, 0x93, 0xd1, 0x18, 0x5b, 0xf1, 0x9b, 0xc1, 0x09, 0x06, 0x61, 0x45, 0x38, 0x0c, 0x5c,
];
const SEED_ID_SFO_5483: [u8; 32] = [
    0xdc, 0x09, 0x0f, 0xd3, 0xd0, 0x58, 0x88, 0xa3, 0xb6, 0x22, 0x8c, 0xdf, 0xce, 0x54, 0x83, 0x0d,
    0x41, 0x40, 0xe5, 0x33, 0x22, 0x48, 0x08, 0x7c, 0x9b, 0x04, 0x28, 0x41, 0x61, 0x61, 0x9b, 0x31,
];
const SEED_ID_SGP_5483: [u8; 32] = [
    0xbc, 0xf4, 0x3d, 0xc0, 0x2a, 0x77, 0xa0, 0x58, 0x77, 0x77, 0xd4, 0x5f, 0xb0, 0x31, 0x4e, 0xa4,
    0x06, 0x00, 0x82, 0x00, 0x8d, 0x5a, 0x1d, 0xf4, 0x76, 0x05, 0xd0, 0x35, 0x7c, 0x76, 0x5a, 0xdc,
];
const SEED_ID_SYD_5483: [u8; 32] = [
    0xb7, 0xa2, 0x3e, 0x48, 0xaa, 0xe4, 0x60, 0x82, 0xf9, 0xc9, 0x52, 0xde, 0x2f, 0x22, 0x5c, 0x7c,
    0x4b, 0xaf, 0xee, 0xe5, 0x0f, 0xea, 0x88, 0xef, 0x50, 0xc5, 0x1b, 0xd0, 0xa6, 0xc4, 0x7c, 0xe8,
];
pub(crate) const SEED_PEER_ID_PINS: &[SeedPeerPin] = &[
    // ── UDP/443, IPv4 ──
    SeedPeerPin {
        addr: "142.93.199.50:443",
        expected_peer_ids: &[&SEED_ID_NYC_443],
    },
    SeedPeerPin {
        addr: "147.182.234.192:443",
        expected_peer_ids: &[&SEED_ID_SFO_443],
    },
    SeedPeerPin {
        addr: "152.42.210.67:443",
        expected_peer_ids: &[&SEED_ID_SGP_443],
    },
    SeedPeerPin {
        addr: "170.64.176.102:443",
        expected_peer_ids: &[&SEED_ID_SYD_443],
    },
    // ── UDP/443, IPv6 ──
    SeedPeerPin {
        addr: "[2604:a880:400:d1:0:3:7db3:f001]:443",
        expected_peer_ids: &[&SEED_ID_NYC_443],
    },
    SeedPeerPin {
        addr: "[2604:a880:4:1d0:0:1:6ba1:f000]:443",
        expected_peer_ids: &[&SEED_ID_SFO_443],
    },
    SeedPeerPin {
        addr: "[2400:6180:0:d2:0:2:d30b:d000]:443",
        expected_peer_ids: &[&SEED_ID_SGP_443],
    },
    SeedPeerPin {
        addr: "[2400:6180:10:200::ba69:b000]:443",
        expected_peer_ids: &[&SEED_ID_SYD_443],
    },
    // ── UDP/5483, IPv4 ──
    SeedPeerPin {
        addr: "142.93.199.50:5483",
        expected_peer_ids: &[&SEED_ID_NYC_5483],
    },
    SeedPeerPin {
        addr: "147.182.234.192:5483",
        expected_peer_ids: &[&SEED_ID_SFO_5483],
    },
    SeedPeerPin {
        addr: "152.42.210.67:5483",
        expected_peer_ids: &[&SEED_ID_SGP_5483],
    },
    SeedPeerPin {
        addr: "170.64.176.102:5483",
        expected_peer_ids: &[&SEED_ID_SYD_5483],
    },
    // ── UDP/5483, IPv6 ──
    SeedPeerPin {
        addr: "[2604:a880:400:d1:0:3:7db3:f001]:5483",
        expected_peer_ids: &[&SEED_ID_NYC_5483],
    },
    SeedPeerPin {
        addr: "[2604:a880:4:1d0:0:1:6ba1:f000]:5483",
        expected_peer_ids: &[&SEED_ID_SFO_5483],
    },
    SeedPeerPin {
        addr: "[2400:6180:0:d2:0:2:d30b:d000]:5483",
        expected_peer_ids: &[&SEED_ID_SGP_5483],
    },
    SeedPeerPin {
        addr: "[2400:6180:10:200::ba69:b000]:5483",
        expected_peer_ids: &[&SEED_ID_SYD_5483],
    },
];

/// How long a seed-pin mismatch refuses its address (issue #1112): a
/// scoped, bounded, expiring backoff — never a process-lifetime
/// tombstone. The window outlives a redial burst but self-heals after an
/// operator re-keys a seed host and fixes its pin row.
const SEED_PIN_REJECTION_TTL: Duration = Duration::from_secs(600);

/// One live seed-pin rejection (issue #1112), scoped to the address that
/// mismatched. `answered` is the identity the pinned address presented and
/// `generation` the transport connection generation the mismatch arrived
/// on — the "session". Guards refuse that exact session (or a fresh
/// session that re-presents the rejected identity at the same address,
/// matched by generation) while a valid connection of the same identity
/// elsewhere stays admitted, whatever the dial completion order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SeedPinRejection {
    /// The pinned address that mismatched (map key, repeated for
    /// snapshots that carry values only).
    addr: SocketAddr,
    /// The identity the pinned address answered with.
    answered: [u8; 32],
    /// The rejected connection's generation, when the transport exposed
    /// one at record time.
    generation: Option<u64>,
    /// When the backoff window ends.
    expires_at: Instant,
}

/// Verdict for one answered dial against a seed pin (issue #1112).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SeedPinVerdict {
    /// The address has no pin: the answered identity stands (TOFU).
    Unpinned,
    /// The answer is inside the pin set.
    Match([u8; 32]),
    /// The answer is outside the pin set: a failed hint. The join path
    /// drops it and continues with the other hints.
    Mismatch { answered: [u8; 32] },
}

/// Decide one answered dial against one address's pin set.
///
/// Pure, so the hint-drop decision is unit-testable without a dial
/// (issue #1112 acceptance). David's 20 Oct 2026 ruling: a mismatch is a
/// failed hint, hint dropped — never a trust anchor. An empty set pins
/// nothing (TOFU).
pub(crate) fn seed_pin_check(expected: &[&[u8; 32]], answered: [u8; 32]) -> SeedPinVerdict {
    if expected.is_empty() {
        SeedPinVerdict::Unpinned
    } else if expected.iter().any(|pin| **pin == answered) {
        SeedPinVerdict::Match(answered)
    } else {
        SeedPinVerdict::Mismatch { answered }
    }
}

/// The pin set for `addr` within `pins`; empty when the row is unpinned
/// or the address is not a pinned row. Both sides are v4-mapped-normalized
/// (#484/#1380 rule, review round 2): a pin configured as
/// `[::ffff:142.93.199.50]:443` must answer for a dial to
/// `142.93.199.50:443` and vice versa.
///
/// Reads the table it is GIVEN, never the process-global test override:
/// a test that needs the compiled-in production pins passes
/// [`SEED_PEER_ID_PINS`] here, so a concurrently-running override test in
/// a shared libtest process cannot empty or rewrite the read (Codex
/// 23 Oct 2026 review).
pub(crate) fn pinned_peer_ids_in(
    pins: &[SeedPeerPin],
    addr: SocketAddr,
) -> &'static [&'static [u8; 32]] {
    let addr = normalize_v4_mapped_addr(addr);
    pins.iter()
        .find(|pin| {
            pin.addr
                .parse::<SocketAddr>()
                .is_ok_and(|pin_addr| normalize_v4_mapped_addr(pin_addr) == addr)
        })
        .map_or(&[], |pin| pin.expected_peer_ids)
}

/// Test-only override for the dial seam's pin table (issue #1112, round
/// 8): a `'static` slice standing in for the compiled-in table so the
/// seam and the guards run end-to-end against a populated table without a
/// production pin row. Hold the [`TestPinTableGuard`] to restore.
#[cfg(test)]
static TEST_DIAL_PIN_TABLE: std::sync::Mutex<Option<&'static [SeedPeerPin]>> =
    std::sync::Mutex::new(None);

/// RAII restore for [`TEST_DIAL_PIN_TABLE`]: the override is unset when
/// the guard drops, so a panicking test cannot leak pins into the next
/// one.
#[cfg(test)]
pub(crate) struct TestPinTableGuard;

#[cfg(test)]
impl TestPinTableGuard {
    fn set(pins: &'static [SeedPeerPin]) -> Self {
        *TEST_DIAL_PIN_TABLE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(pins);
        Self
    }
}

#[cfg(test)]
impl Drop for TestPinTableGuard {
    fn drop(&mut self) {
        *TEST_DIAL_PIN_TABLE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
    }
}

/// The pin table the dial seam and the guards read (issue #1112). The
/// production answer is the compiled-in [`SEED_PEER_ID_PINS`]; test builds
/// may substitute a populated table (see [`TEST_DIAL_PIN_TABLE`]). The
/// lib.rs hint selector and cache-consumption fence call this once and
/// pass the result down, so production keeps one live table while lib
/// tests inject their own table and never read the override (Codex
/// 23 Oct 2026 review).
pub(crate) fn dial_pin_table() -> &'static [SeedPeerPin] {
    #[cfg(test)]
    if let Some(pins) = *TEST_DIAL_PIN_TABLE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
    {
        return pins;
    }
    SEED_PEER_ID_PINS
}

/// Whether `peer` is OUTSIDE the pin set of the (pinned) address `addr`
/// (issue #1112, round 8): the timeless pair verdict, independent of any
/// recorded rejection or its backoff window. This is what catches a
/// connection that never passed the dial seam — an ant-quic-internal
/// coordinator redial of a rejected seed — after the backoff entry
/// expires.
fn seed_pin_mismatch_at(addr: SocketAddr, peer: [u8; 32]) -> bool {
    matches!(seed_pin_gate(addr, peer), SeedPinVerdict::Mismatch { .. })
}

/// The compiled-in pin set for a dial address. Empty = TOFU hint
/// (issue #1112).
#[must_use]
pub(crate) fn pinned_seed_peer_ids(addr: SocketAddr) -> &'static [&'static [u8; 32]] {
    pinned_peer_ids_in(dial_pin_table(), addr)
}

/// The per-address seed-pin gate the dial seam and the hint selector
/// share (#1112 round 5): the verdict for "identity `answered` dialled or
/// observed at `addr`". Composes the pin lookup with [`seed_pin_check`];
/// unpinned addresses and non-seed addresses stay TOFU.
pub(crate) fn seed_pin_gate(addr: SocketAddr, answered: [u8; 32]) -> SeedPinVerdict {
    seed_pin_check(pinned_seed_peer_ids(addr), answered)
}

/// The same gate over an injected table: the form the hint selector and
/// the cache-consumption fence use, so their verdicts come from the table
/// they are handed (the live [`dial_pin_table`] in production, the test's
/// own table in tests) and never from the process-global override.
pub(crate) fn seed_pin_gate_in(
    pins: &[SeedPeerPin],
    addr: SocketAddr,
    answered: [u8; 32],
) -> SeedPinVerdict {
    seed_pin_check(pinned_peer_ids_in(pins, addr), answered)
}

/// `connect_bootstrap_addr`'s pinned-set rule: an empty set pins nothing (TOFU,
/// the x0xd default); a non-empty set admits only member identities.
/// Issue #1112 reuses these semantics for the per-address join pins.
fn bootstrap_pin_set_allows(
    pinned: &std::collections::HashSet<[u8; 32]>,
    answered: [u8; 32],
) -> bool {
    pinned.is_empty() || pinned.contains(&answered)
}

/// One connected peer with the locally OBSERVED origin of its connection
/// (issue #1112 review round 1).
///
/// `remote_addr` is the socket address the local endpoint actually talks
/// to — ant-quic's transport view, not anything the peer announced.
/// `direct` is true only when ant-quic reports the path as directly
/// reachable (no relay in between), so the observed address names the peer
/// itself rather than a relay in front of it. This is the only address
/// evidence the capability-hint selection trusts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PeerOrigin {
    /// The connected peer's authenticated identity.
    pub(crate) peer_id: AntPeerId,
    /// The locally observed remote socket address, when the transport
    /// exposes one (UDP paths do).
    pub(crate) remote_addr: Option<SocketAddr>,
    /// Whether the path is direct (no relay): an observed address behind a
    /// relay names the relay, not the peer.
    pub(crate) direct: bool,
}

/// x0x network node configuration.
///
/// This struct wraps ant-quic's configuration with x0x-specific
/// defaults optimized for gossip network participation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkConfig {
    /// Socket address to bind to. If None, a random port is chosen.
    #[serde(default)]
    pub bind_addr: Option<SocketAddr>,

    /// Bootstrap nodes to connect to on startup.
    #[serde(default)]
    pub bootstrap_nodes: Vec<SocketAddr>,

    /// Maximum number of concurrent connections.
    #[serde(default = "default_max_connections")]
    pub max_connections: u32,

    /// Timeout for establishing connections.
    #[serde(default = "default_connection_timeout")]
    pub connection_timeout: Duration,

    /// Interval for collecting and reporting stats.
    #[serde(default = "default_stats_interval")]
    pub stats_interval: Duration,

    /// Pinned bootstrap peer IDs. When non-empty, `connect_bootstrap_addr()`
    /// rejects peers whose ID is not in this set on configured bootstrap seed
    /// dials. Prevents spoofed bootstrap nodes.
    #[serde(default)]
    pub pinned_bootstrap_peers: std::collections::HashSet<[u8; 32]>,

    /// Inbound connection allowlist. When non-empty, `spawn_accept_loop()`
    /// rejects connections from peers not in this set.
    #[serde(default)]
    pub inbound_allowlist: std::collections::HashSet<[u8; 32]>,

    /// Max concurrent connections from a single IP. Default: 3.
    #[serde(default = "default_max_peers_per_ip")]
    pub max_peers_per_ip: u32,

    /// X0X-0062 reviewer P2 #2: surface ant-quic's best-effort UPnP IGD
    /// port-mapping toggle at the x0x config layer so daemon operators on
    /// networks without IGD support (or with policy against it) can
    /// disable it. ant-quic's default is `true`; x0x mirrors that. When
    /// `false`, x0x calls `port_mapping_enabled(false)` on the ant-quic
    /// builder, which skips the UPnP discovery task entirely.
    ///
    /// Settable via the daemon's TOML config (`port_mapping_enabled = false`)
    /// and via the `--no-port-mapping` CLI flag.
    #[serde(default = "default_port_mapping_enabled")]
    pub port_mapping_enabled: bool,

    /// #417/#462 hermeticity + operator control: surface ant-quic's
    /// first-party mDNS discovery toggle at the x0x config layer. ant-quic's
    /// default is mDNS browsing + advertising WITH auto-connect of
    /// discovered peers; x0x mirrors that (`true`). When `false`, x0x calls
    /// `mdns_enabled(false)` on the ant-quic builder, so co-located nodes
    /// on the same LAN cannot discover and auto-connect to this node — the
    /// hermetic posture for tests, and for operators on hostile-discovery
    /// LANs where unsolicited mDNS-driven connections are policy-forbidden.
    #[serde(default = "default_mdns_enabled")]
    pub mdns_enabled: bool,

    /// X0X-0070b: application-level peer-relay fallback configuration.
    /// Defaults to disabled (matches `RelayPolicy::default()`); the
    /// engine only activates when a runtime explicitly opts in via
    /// `[peer_relay] enabled = true` in TOML.
    #[serde(default)]
    pub peer_relay: PeerRelayConfig,

    /// Gossip-plane identifier (issue #206).
    ///
    /// When `Some(id)`, this node exchanges a plane hello on every new
    /// connection and refuses gossip traffic with peers on a different
    /// plane: mismatched peers are disconnected with a
    /// [`DisconnectReason::PolicyRejection`] tombstone (never proactively
    /// redialed, evicted from the bootstrap cache), and every peer stays
    /// ineligible as a gossip carrier — PlumTree eager sets, pubsub/CRDT
    /// fanout, inbound gossip frames — until plane-cleared. Peers that
    /// present no hello (pre-#206 code, open-plane embedders) are admitted
    /// as legacy after a short grace window so rolling upgrades do not
    /// partition the fleet.
    ///
    /// `None` (library default) = open plane: no hellos sent, no gating —
    /// identical to pre-#206 behaviour. The x0xd daemon maps an unset TOML
    /// `network_id` to the well-known prod plane instead; see
    /// `server::DaemonConfig::resolved_network_id`.
    #[serde(default)]
    pub network_id: Option<String>,
    /// Opt-in strict plane-hello enforcement (issue #2528).
    ///
    /// Only effective when `network_id` is `Some(_)`. When `true`, peers that
    /// fail to present a matching plane hello within the legacy grace window
    /// (10 s) are never promoted to legacy-cleared state, receive a plain
    /// disconnect (no permanent [`DisconnectReason::PolicyRejection`] ban),
    /// and cannot exchange direct messages (`0x10`/`0x11`) until cleared.
    #[serde(default)]
    pub require_plane_hello: bool,
    /// Issue #120: opt-in surfacing of the transport-observed peer address
    /// as a coarse, masked origin token (`/24` v4, `/48` v6) on
    /// point-to-point DM surfaces only (DM-receive WS/SSE event + per-peer
    /// `GET /diagnostics/dm`). Default `false`: when disabled the fields are
    /// entirely absent and wire behaviour is byte-identical to before. The
    /// token is never gossiped, never announced, and never appears on
    /// `/peers`.
    #[serde(default)]
    pub observed_prefix_enabled: bool,

    /// Serve MASQUE relay sessions for other peers (ant-quic ADR-019).
    ///
    /// When `false`, ant-quic builds no relay server and refuses relay
    /// requests with `403`; the node still uses relays, coordinates hole
    /// punching and observes addresses. The x0xd daemon sets this from
    /// [`resolve_relay_service_enabled`].
    #[serde(default = "default_relay_service_enabled")]
    pub relay_service_enabled: bool,

    /// Maximum outbound upload rate in megabits per second (`[network] max_upload_mbps`).
    ///
    /// `None` (library default) runs measure-only. `x0xd` resolves an unset TOML
    /// key via [`upload_cap::resolve_max_upload_mbps`] (`3.0` Mbps on Leaf, off on Full).
    #[serde(default)]
    pub max_upload_mbps: Option<f64>,

    /// MASQUE relay forwarding mode (`[network] relay_forward_mode`, default `Hybrid`).
    ///
    /// Opt out to stream-only forwarding by setting `"stream"`.
    #[serde(default = "default_relay_forward_mode")]
    pub relay_forward_mode: ant_quic::masque::RelayForwardMode,

    /// Automatic relay-to-direct path migration (`[network] auto_migrate`, default `true`).
    ///
    /// Uses `AQPM` v1 coordinated hole-punching and `InConnectionMigrationV1` (`0x50C6`)
    /// to upgrade live relayed connections to direct in place. Opt out by setting `false`.
    #[serde(default = "default_auto_migrate")]
    pub auto_migrate: bool,

    /// Standby MASQUE relay failover (`[network] standby_relay_failover`, default `true`).
    ///
    /// Retains a validated standby relay path (`0x50C7`) after migrating to direct.
    /// Opt out by setting `false`.
    #[serde(default = "default_standby_relay_failover")]
    pub standby_relay_failover: bool,

    /// PREF64 / NAT64 IPv4-to-IPv6 candidate synthesis (`[network] nat64_synthesis`, default `true`).
    ///
    /// Opt out by setting `false`.
    #[serde(default = "default_nat64_synthesis")]
    pub nat64_synthesis: bool,

    /// Firewall-safe keep-alive interval policy (`[network] keep_alive_policy`, default `PathAdaptive`).
    ///
    /// Uses 22 s keep-alives on unverified/translated paths and promotes global direct
    /// paths to 55 s once confirmed by peer dial-back. Opt out to flat 15 s via `"fixed"`.
    #[serde(
        default = "default_keep_alive_policy",
        with = "serde_keep_alive_policy"
    )]
    pub keep_alive_policy: ant_quic::KeepAlivePolicy,

    /// Explicit operator opt-in to advertise relay/coordinator capability and
    /// qualify as plausibly public without peer-verified global reachability
    /// (`[network] force_advertise_public`, default `false`).
    ///
    /// Intended for manually port-forwarded hosts or operator-trusted edges
    /// without forcing `Full` gossip participation.
    #[serde(default)]
    pub force_advertise_public: bool,
}

/// Whether a node qualifies as plausibly publicly reachable for relay/coordinator
/// capability advertising and auto-promotion eligibility.
///
/// Returns `true` only when `status.direct_reachability_scope` is
/// `Some(ant_quic::ReachabilityScope::Global)` or `explicit_opt_in` is `true`.
/// `status.port_mapping_active` alone does not qualify because router port
/// mappings succeed behind CGNAT without proving public reachability.
#[must_use]
pub fn is_plausibly_public(status: &ant_quic::NodeStatus, explicit_opt_in: bool) -> bool {
    status
        .direct_reachability_scope
        .is_some_and(|scope| matches!(scope, ant_quic::ReachabilityScope::Global))
        || explicit_opt_in
}

/// Bounded community MASQUE relay quota sizing for auto-promoted public nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommunityRelayQuotaPolicy {
    /// Maximum concurrent MASQUE relay sessions.
    pub max_sessions: usize,
    /// Per-session bandwidth ceiling in bytes per second.
    pub max_session_bytes_per_sec: u64,
    /// Aggregate relay bandwidth ceiling across all sessions in bytes per second.
    pub max_global_bytes_per_sec: u64,
    /// Idle session eviction timeout in seconds.
    pub session_idle_timeout_secs: u64,
}

impl CommunityRelayQuotaPolicy {
    /// Convert this policy into an [`ant_quic::RelayServiceQuota`].
    #[must_use]
    pub fn to_ant_quic_quota(self) -> ant_quic::RelayServiceQuota {
        ant_quic::RelayServiceQuota {
            max_sessions: self.max_sessions,
            max_session_bytes_per_sec: self.max_session_bytes_per_sec,
            max_global_bytes_per_sec: self.max_global_bytes_per_sec,
            session_idle_timeout: Duration::from_secs(self.session_idle_timeout_secs),
        }
    }
}

/// Default bounded community relay quota parameters for auto-promoted public nodes.
pub const DEFAULT_COMMUNITY_RELAY_MAX_SESSIONS: usize = 8;
/// Per-session cap (62,500 B/s, a quarter of the aggregate) so at least four
/// sessions share an auto-promoted community relay.
pub const DEFAULT_COMMUNITY_RELAY_SESSION_BPS: u64 = 62_500;
/// Aggregate relay ceiling (2 Mbit/s) for auto-promoted community relays.
pub const DEFAULT_COMMUNITY_RELAY_GLOBAL_BPS: u64 = 250_000;
/// Floor for positive explicit upload-cap derivations (64 KiB/s) unless the upload cap itself is smaller.
pub const MIN_COMMUNITY_RELAY_GLOBAL_BPS: u64 = 64 * 1024;
/// Default idle session timeout (120 s) for auto-promoted community relays.
pub const DEFAULT_COMMUNITY_RELAY_IDLE_TIMEOUT_SECS: u64 = 120;

/// Compute bounded community MASQUE relay quotas for an auto-promoted public node.
///
/// The aggregate relay budget never exceeds [`DEFAULT_COMMUNITY_RELAY_GLOBAL_BPS`].
/// When `max_upload_mbps` is explicitly configured to a positive finite value, the
/// budget is also capped at 30% of that upload ceiling (floored at
/// [`MIN_COMMUNITY_RELAY_GLOBAL_BPS`] without ever exceeding the configured upload
/// ceiling). Per-session throughput is always clamped to `<= max_global_bytes_per_sec`.
#[must_use]
pub fn compute_community_relay_quota(max_upload_mbps: Option<f64>) -> CommunityRelayQuotaPolicy {
    let max_global_bytes_per_sec = match max_upload_mbps {
        Some(mbps) if mbps.is_finite() && mbps > 0.0 => {
            let total_bps = (mbps * 125_000.0).floor().max(1.0) as u64;
            let thirty_pct = ((mbps * 125_000.0) * 0.30).floor() as u64;
            thirty_pct
                .max(MIN_COMMUNITY_RELAY_GLOBAL_BPS)
                .min(total_bps)
                .min(DEFAULT_COMMUNITY_RELAY_GLOBAL_BPS)
        }
        _ => DEFAULT_COMMUNITY_RELAY_GLOBAL_BPS,
    };
    let max_session_bytes_per_sec =
        DEFAULT_COMMUNITY_RELAY_SESSION_BPS.min(max_global_bytes_per_sec);
    CommunityRelayQuotaPolicy {
        max_sessions: DEFAULT_COMMUNITY_RELAY_MAX_SESSIONS,
        max_session_bytes_per_sec,
        max_global_bytes_per_sec,
        session_idle_timeout_secs: DEFAULT_COMMUNITY_RELAY_IDLE_TIMEOUT_SECS,
    }
}

/// Whether an auto-promoted daemon should automatically enable bounded community
/// MASQUE relay serving under `quota`.
///
/// An explicit operator `relay_service_enabled` setting (`Some(true)` or
/// `Some(false)`) always wins over automatic promotion, and an explicit upload
/// cap too small to meet [`MIN_COMMUNITY_RELAY_GLOBAL_BPS`] withholds automatic
/// relay serving rather than advertising an unusable relay.
#[must_use]
pub fn should_auto_enable_community_relay(
    explicit_relay_service_enabled: Option<bool>,
    auto_promote_public: bool,
    is_auto_promoted: bool,
    quota: CommunityRelayQuotaPolicy,
) -> bool {
    explicit_relay_service_enabled.is_none()
        && auto_promote_public
        && is_auto_promoted
        && quota.max_sessions > 0
        && quota.max_global_bytes_per_sec >= MIN_COMMUNITY_RELAY_GLOBAL_BPS
}

/// Parse `[network] relay_forward_mode` (`"stream"` or `"hybrid"`).
///
/// # Errors
/// Returns a human-readable validation error for unknown values.
pub fn parse_relay_forward_mode(value: &str) -> Result<ant_quic::masque::RelayForwardMode, String> {
    match value.trim().to_ascii_lowercase().as_str() {
        "stream" => Ok(ant_quic::masque::RelayForwardMode::Stream),
        "hybrid" => Ok(ant_quic::masque::RelayForwardMode::Hybrid),
        other => Err(format!(
            "network.relay_forward_mode: unsupported value '{other}' (expected \"stream\" or \"hybrid\")"
        )),
    }
}

/// Parse `[network] keep_alive_policy` (`"path_adaptive"` or `"fixed"`).
///
/// # Errors
/// Returns a human-readable validation error for unknown values.
pub fn parse_keep_alive_policy(value: &str) -> Result<ant_quic::KeepAlivePolicy, String> {
    match value.trim().to_ascii_lowercase().as_str() {
        "path_adaptive" => Ok(ant_quic::KeepAlivePolicy::path_adaptive()),
        "fixed" => Ok(ant_quic::KeepAlivePolicy::Fixed),
        _ => Err(format!(
            "network.keep_alive_policy: unsupported value '{value}' (expected \"path_adaptive\" or \"fixed\")"
        )),
    }
}

mod serde_keep_alive_policy {
    use super::parse_keep_alive_policy;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum KeepAlivePolicyRepr {
        Name(String),
        Policy(ant_quic::KeepAlivePolicy),
    }

    pub(super) fn serialize<S>(
        policy: &ant_quic::KeepAlivePolicy,
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if *policy == ant_quic::KeepAlivePolicy::Fixed {
            serializer.serialize_str("fixed")
        } else if *policy == ant_quic::KeepAlivePolicy::path_adaptive() {
            serializer.serialize_str("path_adaptive")
        } else {
            policy.serialize(serializer)
        }
    }

    pub(super) fn deserialize<'de, D>(
        deserializer: D,
    ) -> Result<ant_quic::KeepAlivePolicy, D::Error>
    where
        D: Deserializer<'de>,
    {
        match KeepAlivePolicyRepr::deserialize(deserializer)? {
            KeepAlivePolicyRepr::Name(name) => {
                parse_keep_alive_policy(&name).map_err(serde::de::Error::custom)
            }
            KeepAlivePolicyRepr::Policy(policy) => Ok(policy),
        }
    }
}

/// Effective relay-serving setting for a node (#1642).
///
/// An explicit operator value wins. Otherwise a [`ParticipationMode::Full`]
/// node serves relay sessions and a [`ParticipationMode::Leaf`] node does not.
///
/// [`ParticipationMode::Full`]: crate::gossip::ParticipationMode::Full
/// [`ParticipationMode::Leaf`]: crate::gossip::ParticipationMode::Leaf
#[must_use]
pub fn resolve_relay_service_enabled(
    explicit: Option<bool>,
    mode: crate::gossip::ParticipationMode,
) -> bool {
    explicit.unwrap_or(matches!(mode, crate::gossip::ParticipationMode::Full))
}

/// X0X-0070b: TOML-shaped configuration for the peer-relay fallback
/// path. `enabled` is the master gate; the failure trigger
/// (`fail_threshold` over `fail_window_ms`) controls when a peer is
/// marked `needs_relay`; `candidates` seeds the candidate set the
/// engine picks from when falling back. Gossip-announced relay
/// candidates (future) are merged on top of `candidates` at runtime.
///
/// # Forward-path hardening (#193, default-on)
///
/// Enabling the relay no longer opens an unbounded relay. The forward
/// arm is gated + bounded by (all enforced in
/// [`crate::peer_relay::PeerRelay::disposition_for`]):
/// - `require_contact_to_relay` (**default `true`**) — refuse to forward
///   on behalf of any sender not in the local contact store. Set `false`
///   only for an explicitly-open relay (e.g. a public DERP).
/// - `max_forwards_per_sender` / `max_total_forwards` over
///   `limit_window_ms` — per-sender + global forward-rate caps.
/// - `max_forward_bytes_per_window` — total forwarded bytes per window.
///
/// These still apply when the contact gate is off, so an explicitly-open
/// relay is never unbounded. See [`crate::peer_relay::RelayPolicy`] for
/// the engine-side detail and [`crate::peer_relay::RelayRefusal`] for the
/// refusal reasons.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerRelayConfig {
    /// Master gate. Defaults to `false`.
    #[serde(default)]
    pub enabled: bool,

    /// When `true` (the **secure default**), the forward arm refuses any
    /// relay request whose authenticated `sender_agent_id` is not a local
    /// contact (#193). Set `false` only for an explicitly-open relay.
    #[serde(default = "default_peer_relay_require_contact")]
    pub require_contact_to_relay: bool,

    /// Direct-DM failures within `fail_window_ms` before a peer is
    /// marked `needs_relay`. Defaults to
    /// [`crate::peer_relay::DEFAULT_FAIL_THRESHOLD`]. Clamped to
    /// `>= 1` at policy-conversion time so a misconfigured `0` does
    /// not silently disable the threshold.
    #[serde(default = "default_peer_relay_fail_threshold")]
    pub fail_threshold: u32,

    /// Sliding window (milliseconds) over which `fail_threshold` is
    /// counted. Defaults to
    /// [`crate::peer_relay::DEFAULT_FAIL_WINDOW`] in milliseconds.
    #[serde(default = "default_peer_relay_fail_window_ms")]
    pub fail_window_ms: u64,

    /// Max forwards a single sender may request within `limit_window_ms`
    /// before being throttled (#193). Defaults to
    /// [`crate::peer_relay::DEFAULT_MAX_FORWARDS_PER_SENDER`].
    #[serde(default = "default_peer_relay_max_forwards_per_sender")]
    pub max_forwards_per_sender: u32,

    /// Max total forwards (all senders combined) within `limit_window_ms`
    /// — the global concurrent-forward cap (#193). Defaults to
    /// [`crate::peer_relay::DEFAULT_MAX_TOTAL_FORWARDS`].
    #[serde(default = "default_peer_relay_max_total_forwards")]
    pub max_total_forwards: u32,

    /// Sliding window (milliseconds) for the rate + bandwidth caps above
    /// (#193). Defaults to
    /// [`crate::peer_relay::DEFAULT_RELAY_LIMIT_WINDOW`] in milliseconds.
    /// `0` is clamped to [`crate::peer_relay::MIN_RELAY_LIMIT_WINDOW`] during
    /// policy conversion so the caps can never become implicitly unlimited.
    #[serde(default = "default_peer_relay_limit_window_ms")]
    pub limit_window_ms: u64,

    /// Max total forwarded bytes within `limit_window_ms` before
    /// refusals (#193). Defaults to
    /// [`crate::peer_relay::DEFAULT_MAX_FORWARD_BYTES_PER_WINDOW`].
    #[serde(default = "default_peer_relay_max_forward_bytes")]
    pub max_forward_bytes_per_window: u64,

    /// Hex-encoded `AgentId`s that act as relay candidates. The MVP
    /// (X0X-0070b) loads these from TOML; future revisions merge in
    /// gossip-announced candidates at runtime. Each candidate MUST
    /// have a directly reachable public address - the relay path
    /// sends `RelayedDm` to candidates via the same direct-DM
    /// transport, which requires a healthy direct path between the
    /// sender and the candidate.
    #[serde(default)]
    pub candidates: Vec<String>,
}

fn default_peer_relay_require_contact() -> bool {
    true
}

fn default_peer_relay_fail_threshold() -> u32 {
    crate::peer_relay::DEFAULT_FAIL_THRESHOLD
}

fn default_peer_relay_fail_window_ms() -> u64 {
    u64::try_from(crate::peer_relay::DEFAULT_FAIL_WINDOW.as_millis()).unwrap_or(u64::MAX)
}

fn default_peer_relay_max_forwards_per_sender() -> u32 {
    crate::peer_relay::DEFAULT_MAX_FORWARDS_PER_SENDER
}

fn default_peer_relay_max_total_forwards() -> u32 {
    crate::peer_relay::DEFAULT_MAX_TOTAL_FORWARDS
}

fn default_peer_relay_limit_window_ms() -> u64 {
    u64::try_from(crate::peer_relay::DEFAULT_RELAY_LIMIT_WINDOW.as_millis()).unwrap_or(u64::MAX)
}

fn default_peer_relay_max_forward_bytes() -> u64 {
    crate::peer_relay::DEFAULT_MAX_FORWARD_BYTES_PER_WINDOW
}

/// #484: normalize a v4-mapped IPv6 socket address (`::ffff:a.b.c.d`) to
/// its plain IPv4 form — cached/announced addresses observed as mapped-v6
/// wedge sends with "No route to host" on hosts whose mapped-v6 egress is
/// refused. Non-mapped addresses pass through unchanged (durable fix
/// ant-quic#269).
#[must_use]
pub fn normalize_v4_mapped_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(std::net::IpAddr::V4(v4), v6.port()),
            None => SocketAddr::V6(v6),
        },
        v4 => v4,
    }
}

#[cfg(test)]
const MAX_CACHE_ADDRESSES: usize = 10;
#[cfg(test)]
const MAX_HINT_ADDRESSES: usize = 6;

/// Merge addresses into a bootstrap cache entry atomically via `ant-quic 0.34.0`
/// without overwriting capabilities, stats, tokens, or reachability evidence
/// already gathered by `observe_direct_reachability` / `observe_inbound_peer_address`.
///
/// `PeerSource::Connection` delegates to `BootstrapCache::add_from_connection`
/// (front-inserts up to 10 addresses, upgrades `Merge -> Connection`, refreshes
/// `last_seen`). `PeerSource::Merge` (gossip/presence hints) delegates to
/// `BootstrapCache::add_unverified_hint` (typed per-netgroup eclipse caps on
/// both insert and merge, 6-address hint sub-quota, `Tried`-preserving eviction,
/// never refreshes `last_seen`).
pub(crate) async fn merge_peer_addresses_in_cache(
    cache: &ant_quic::BootstrapCache,
    peer_id: AntPeerId,
    addrs: Vec<SocketAddr>,
    source: PeerSource,
) {
    let mut seen = Vec::with_capacity(addrs.len());
    for addr in addrs.into_iter().map(normalize_v4_mapped_addr) {
        if !seen.contains(&addr) {
            seen.push(addr);
        }
    }
    if seen.is_empty() {
        return;
    }
    match source {
        PeerSource::Connection => {
            cache.add_from_connection(peer_id, seen, None).await;
        }
        _ => {
            cache.add_unverified_hint(peer_id, seen).await;
        }
    }
}

/// Dial candidates for a peer-authenticated fallback dial.
///
/// Explicit caller `addrs` are always kept. Cached-only addresses drop any
/// exact address another peer is connected on, and drop addresses on a
/// relay/seed IP when another non-relay candidate exists: such a cache row
/// is almost always an ephemeral MASQUE relay port from a prior session,
/// and asking the relay to forward to its own closed port cannot reach the
/// target.
pub(crate) fn fallback_dial_candidates(
    addrs: &[SocketAddr],
    cached: &[SocketAddr],
    other_exact_addrs: &std::collections::HashSet<SocketAddr>,
    other_relay_ips: &std::collections::HashSet<std::net::IpAddr>,
) -> Vec<SocketAddr> {
    let mut candidates: Vec<SocketAddr> = Vec::with_capacity(addrs.len() + cached.len());
    for addr in addrs.iter().copied().map(normalize_v4_mapped_addr) {
        if !candidates.contains(&addr) {
            candidates.push(addr);
        }
    }
    let mut cached_only: Vec<SocketAddr> = Vec::new();
    for addr in cached.iter().copied().map(normalize_v4_mapped_addr) {
        if !other_exact_addrs.contains(&addr)
            && !candidates.contains(&addr)
            && !cached_only.contains(&addr)
        {
            cached_only.push(addr);
        }
    }
    let has_non_relay_candidate = candidates
        .iter()
        .chain(cached_only.iter())
        .any(|a| !other_relay_ips.contains(&a.ip()));
    candidates.extend(
        cached_only
            .into_iter()
            .filter(|a| !(has_non_relay_candidate && other_relay_ips.contains(&a.ip()))),
    );
    candidates
}

/// Connection pool cap for a configured `max_connections`; `0` maps to
/// [`DEFAULT_MAX_CONNECTIONS`].
pub(crate) fn effective_max_connections_for(configured_max: u32) -> usize {
    if configured_max == 0 {
        DEFAULT_MAX_CONNECTIONS as usize
    } else {
        configured_max as usize
    }
}

/// Whether the background feeler task should probe a cached peer on this tick.
/// Skips when offline (`connection_count == 0`) or within two slots of the
/// connection pool limit (`configured_max == 0` maps to `DEFAULT_MAX_CONNECTIONS`).
pub(crate) fn feeler_should_run(connection_count: usize, configured_max: u32) -> bool {
    if connection_count == 0 {
        return false;
    }
    let max = effective_max_connections_for(configured_max);
    connection_count < max.saturating_sub(2)
}

/// Select a candidate peer from the bootstrap cache for background feeler
/// verification. Sorted by quality_score ascending so the weakest cached
/// peer is verified first.
pub(crate) fn select_feeler_peer(
    peers: &[CachedPeer],
    own_id: &AntPeerId,
    connected: &[AntPeerId],
    pins: &[SeedPeerPin],
    recently_probed: &std::collections::HashSet<AntPeerId>,
    is_suppressed: impl Fn([u8; 32]) -> bool,
) -> Option<CachedPeer> {
    let mut candidates: Vec<&CachedPeer> = peers
        .iter()
        .filter(|p| {
            if p.peer_id == *own_id || connected.contains(&p.peer_id) {
                return false;
            }
            if recently_probed.contains(&p.peer_id) || is_suppressed(p.peer_id.0) {
                return false;
            }
            if !p.capabilities.reachable_addresses.is_empty() {
                return false;
            }
            let addrs = p.preferred_addresses();
            if !addrs.iter().any(|a| crate::is_publicly_advertisable(*a)) {
                return false;
            }
            if p.stats.failure_count > p.stats.success_count.saturating_mul(2) {
                return false;
            }
            let all_pin_mismatch = !addrs.is_empty()
                && addrs.iter().all(|a| {
                    matches!(
                        seed_pin_gate_in(pins, *a, p.peer_id.0),
                        SeedPinVerdict::Mismatch { .. }
                    )
                });
            !all_pin_mismatch
        })
        .collect();
    candidates.sort_by(|a, b| {
        a.quality_score
            .partial_cmp(&b.quality_score)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    candidates.first().map(|p| (*p).clone())
}

/// (#1380 RC5) The pure core of [`NetworkNode::seed_reachability`]:
/// normalize configured and observed UDP addresses with
/// [`normalize_v4_mapped_addr`] — a v4-mapped `::ffff:a.b.c.d` config
/// entry and the plain `a.b.c.d` the connection table reports (or the
/// reverse; #484 records ant-quic observing mapped forms) are the same
/// seed — then intersect. Normalization also de-duplicates equivalent
/// aliases in the configured list. Native IPv6 addresses and ports pass
/// through untouched, so distinct seeds stay distinct.
fn count_reachable_seeds(configured: &[SocketAddr], observed_udp: &[SocketAddr]) -> (u64, u64) {
    let configured: std::collections::HashSet<SocketAddr> = configured
        .iter()
        .copied()
        .map(normalize_v4_mapped_addr)
        .collect();
    if configured.is_empty() {
        return (0, 0);
    }
    let connected = observed_udp
        .iter()
        .copied()
        .map(normalize_v4_mapped_addr)
        .filter(|addr| configured.contains(addr))
        .collect::<std::collections::HashSet<SocketAddr>>()
        .len() as u64;
    (configured.len() as u64, connected)
}
impl Default for PeerRelayConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            require_contact_to_relay: default_peer_relay_require_contact(),
            fail_threshold: default_peer_relay_fail_threshold(),
            fail_window_ms: default_peer_relay_fail_window_ms(),
            max_forwards_per_sender: default_peer_relay_max_forwards_per_sender(),
            max_total_forwards: default_peer_relay_max_total_forwards(),
            limit_window_ms: default_peer_relay_limit_window_ms(),
            max_forward_bytes_per_window: default_peer_relay_max_forward_bytes(),
            candidates: Vec::new(),
        }
    }
}

impl PeerRelayConfig {
    /// Convert this TOML-shaped config into a [`crate::peer_relay::RelayPolicy`]
    /// for the engine. `candidates` is NOT carried in the policy - it
    /// lives on `Agent` as separately-mutable runtime state populated
    /// from this config and the gossip-announce subscriber.
    ///
    /// `fail_threshold` is clamped to `>= 1` so a misconfigured `0`
    /// never silently flips the engine into "every failure triggers
    /// relay". `limit_window_ms` is clamped to the documented positive
    /// [`crate::peer_relay::MIN_RELAY_LIMIT_WINDOW`] boundary so zero cannot
    /// disable rate or bandwidth accounting. `freshness` is taken from the
    /// engine's own default since it is not currently surfaced in the TOML
    /// schema.
    #[must_use]
    pub fn to_policy(&self) -> crate::peer_relay::RelayPolicy {
        let defaults = crate::peer_relay::RelayPolicy::default();
        crate::peer_relay::RelayPolicy {
            enabled: self.enabled,
            fail_threshold: self.fail_threshold.max(1),
            fail_window: Duration::from_millis(self.fail_window_ms),
            freshness: defaults.freshness,
            require_contact_to_relay: self.require_contact_to_relay,
            max_forwards_per_sender: self.max_forwards_per_sender,
            max_total_forwards: self.max_total_forwards,
            limit_window: Duration::from_millis(self.limit_window_ms)
                .max(crate::peer_relay::MIN_RELAY_LIMIT_WINDOW),
            max_forward_bytes_per_window: self.max_forward_bytes_per_window,
        }
    }
}

fn default_max_connections() -> u32 {
    DEFAULT_MAX_CONNECTIONS
}

fn default_port_mapping_enabled() -> bool {
    true
}

fn default_mdns_enabled() -> bool {
    true
}

fn default_relay_service_enabled() -> bool {
    true
}

fn default_relay_forward_mode() -> ant_quic::masque::RelayForwardMode {
    ant_quic::masque::RelayForwardMode::Hybrid
}

fn default_auto_migrate() -> bool {
    true
}

fn default_standby_relay_failover() -> bool {
    true
}

fn default_nat64_synthesis() -> bool {
    true
}

fn default_keep_alive_policy() -> ant_quic::KeepAlivePolicy {
    ant_quic::KeepAlivePolicy::path_adaptive()
}

fn default_connection_timeout() -> Duration {
    DEFAULT_CONNECTION_TIMEOUT
}

fn default_stats_interval() -> Duration {
    DEFAULT_STATS_INTERVAL
}

fn default_max_peers_per_ip() -> u32 {
    3
}

fn dial_allowed(addr: &SocketAddr, isolated: bool) -> bool {
    !isolated || !crate::is_globally_routable(addr.ip())
}

fn without_isolated_addrs(mut addrs: Vec<SocketAddr>, isolated: bool) -> Vec<SocketAddr> {
    addrs.retain(|addr| dial_allowed(addr, isolated));
    addrs
}

/// Quick check whether the host can bind an IPv6 socket.
///
/// Returns `false` if IPv6 is not available (e.g., containers, VMs,
/// or hosts with `net.ipv6.conf.all.disable_ipv6 = 1`).
fn check_ipv6_available() -> bool {
    std::net::UdpSocket::bind("[::1]:0").is_ok()
}

/// Whether this process must stay off the deployed mesh: a unit-test build, or
/// `X0X_TEST_ISOLATION=1`, which the nextest wrapper and the daemon test
/// harness set for the daemons they start. `X0X_TEST_LIVE_MESH=1` lifts it for
/// a test whose purpose is to reach real nodes.
fn test_isolation_active() -> bool {
    let set = |name: &str| std::env::var_os(name).is_some_and(|value| value == "1");
    (cfg!(test) || set("X0X_TEST_ISOLATION")) && !set("X0X_TEST_LIVE_MESH")
}

impl NetworkConfig {
    /// mDNS with no private plane finds any live daemon on the LAN, this
    /// host's own included, and connects to it.
    fn mdns_allowed(&self, isolated: bool) -> bool {
        let private_plane = self
            .network_id
            .as_deref()
            .is_some_and(|id| id != crate::server::PROD_PLANE_ID);
        self.mdns_enabled && (!isolated || private_plane)
    }

    fn known_peers(&self, isolated: bool) -> impl Iterator<Item = SocketAddr> + '_ {
        self.bootstrap_nodes
            .iter()
            .copied()
            .filter(move |addr| dial_allowed(addr, isolated))
    }
}

impl Default for NetworkConfig {
    fn default() -> Self {
        // Parse default bootstrap peers, filtering out IPv6 addresses
        // if IPv6 is not available on this host. This avoids wasting time
        // on deterministic connection failures during bootstrap.
        let ipv6_available = check_ipv6_available();
        let bootstrap_nodes = DEFAULT_BOOTSTRAP_PEERS
            .iter()
            .filter_map(|addr| addr.parse::<std::net::SocketAddr>().ok())
            .filter(|addr| ipv6_available || addr.is_ipv4())
            .collect();

        Self {
            bind_addr: None,
            bootstrap_nodes,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            connection_timeout: DEFAULT_CONNECTION_TIMEOUT,
            stats_interval: DEFAULT_STATS_INTERVAL,
            pinned_bootstrap_peers: std::collections::HashSet::new(),
            inbound_allowlist: std::collections::HashSet::new(),
            max_peers_per_ip: 3,
            port_mapping_enabled: true,
            mdns_enabled: true,
            peer_relay: PeerRelayConfig::default(),
            network_id: None,
            require_plane_hello: false,
            observed_prefix_enabled: false,
            relay_service_enabled: true,
            max_upload_mbps: None,
            relay_forward_mode: default_relay_forward_mode(),
            auto_migrate: default_auto_migrate(),
            standby_relay_failover: default_standby_relay_failover(),
            nat64_synthesis: default_nat64_synthesis(),
            keep_alive_policy: default_keep_alive_policy(),
            force_advertise_public: false,
        }
    }
}

/// Snapshot of relay-to-direct migration and `AQPM` v1 hole-punch counters.
///
/// Fields are sampled with independent `Relaxed` atomic loads, so totals may
/// lag one another briefly while a migration is completing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct MigrationDiagnosticsSnapshot {
    /// Finished relay-to-direct migration attempts (`successful + failed`;
    /// tasks cancelled by shutdown or connection close are excluded).
    pub attempts: u64,
    /// Successful migrations to direct paths.
    pub successful: u64,
    /// Failed migration attempts.
    pub failed: u64,
    /// Candidate direct paths probed.
    pub paths_probed: u64,
    /// Running average duration in milliseconds across successful migrations only.
    pub avg_migration_time_ms: u64,
    /// `AQPM` v1 coordinated hole-punch exchanges accepted by peers.
    pub relay_punch_coordinated: u64,
    /// `AQPM` v1 exchanges that fell back to unilateral probing.
    pub relay_punch_fallbacks: u64,
}

/// Statistics for the network node.
#[derive(Debug, Clone, Default)]
pub struct NetworkStats {
    /// Total number of connections established.
    pub total_connections: u64,
    /// Currently active connections.
    pub active_connections: u32,
    /// Total bytes sent.
    pub bytes_sent: u64,
    /// Total bytes received.
    pub bytes_received: u64,
    /// Number of peers in the local view.
    pub peer_count: usize,
}

/// Snapshot of the x0x-side QUIC connection pool.
#[derive(Debug, Clone, Serialize)]
pub struct ConnectionPoolDiagnosticsSnapshot {
    /// Peers currently tracked by the pool.
    pub active_count: usize,
    /// Maximum tracked active connections before LRU eviction.
    pub max_connections: usize,
    /// Idle eviction threshold in seconds.
    pub idle_evict_after_secs: u64,
    /// Connections evicted because they were idle beyond the threshold.
    pub idle_evictions_total: u64,
    /// Connections evicted because the pool was over the configured cap.
    pub lru_evictions_total: u64,
    /// Send-path reconnect/readiness failures observed by the pool facade.
    pub establish_failures_total: u64,
}

#[derive(Debug, Clone, Copy)]
struct PooledConnection {
    last_used: Instant,
}

#[derive(Debug, Default)]
struct ConnectionPoolState {
    peers: HashMap<AntPeerId, PooledConnection>,
    last_sweep: Option<Instant>,
}

#[derive(Debug)]
struct ConnectionPool {
    inner: Mutex<ConnectionPoolState>,
    max_connections: usize,
    idle_evict_after: Duration,
    sweep_interval: Duration,
    idle_evictions_total: AtomicU64,
    lru_evictions_total: AtomicU64,
    establish_failures_total: AtomicU64,
}

impl ConnectionPool {
    fn new(max_connections: usize, idle_evict_after: Duration, sweep_interval: Duration) -> Self {
        Self {
            inner: Mutex::new(ConnectionPoolState::default()),
            max_connections: max_connections.max(1),
            idle_evict_after,
            sweep_interval,
            idle_evictions_total: AtomicU64::new(0),
            lru_evictions_total: AtomicU64::new(0),
            establish_failures_total: AtomicU64::new(0),
        }
    }

    fn note_activity(&self, peer_id: AntPeerId) -> Vec<AntPeerId> {
        let now = Instant::now();
        let Ok(mut inner) = self.inner.lock() else {
            error!("connection pool map poisoned while recording activity");
            return Vec::new();
        };
        inner
            .peers
            .insert(peer_id, PooledConnection { last_used: now });
        self.enforce_lru_cap_locked(&mut inner.peers)
    }

    fn sync_connected_peers(&self, peers: Vec<(AntPeerId, Instant)>) -> Vec<AntPeerId> {
        let Ok(mut inner) = self.inner.lock() else {
            error!("connection pool map poisoned while syncing peers");
            return Vec::new();
        };

        let mut connected = std::collections::HashSet::with_capacity(peers.len());
        for (peer_id, last_activity) in peers {
            connected.insert(peer_id);
            inner
                .peers
                .entry(peer_id)
                .and_modify(|entry| {
                    if last_activity > entry.last_used {
                        entry.last_used = last_activity;
                    }
                })
                .or_insert(PooledConnection {
                    last_used: last_activity,
                });
        }
        inner.peers.retain(|peer_id, _| connected.contains(peer_id));
        self.enforce_lru_cap_locked(&mut inner.peers)
    }

    fn evict_idle(&self, now: Instant) -> Vec<AntPeerId> {
        let Ok(mut inner) = self.inner.lock() else {
            error!("connection pool map poisoned while evicting idle peers");
            return Vec::new();
        };

        // Instant advances while the process is stopped (SIGSTOP, cgroup
        // freezer, VM pause); credit sweep delay past one interval so pause
        // time is not counted as peer idleness.
        let stall_credit = inner.last_sweep.map_or(Duration::ZERO, |prev| {
            now.saturating_duration_since(prev)
                .saturating_sub(self.sweep_interval)
        });
        inner.last_sweep = Some(inner.last_sweep.map_or(now, |prev| prev.max(now)));

        if !stall_credit.is_zero() {
            for pooled in inner.peers.values_mut() {
                if pooled.last_used < now {
                    pooled.last_used = pooled
                        .last_used
                        .checked_add(stall_credit)
                        .map_or(now, |credited| credited.min(now));
                }
            }
        }

        let mut evicted = Vec::new();
        inner.peers.retain(|peer_id, pooled| {
            let should_keep =
                now.saturating_duration_since(pooled.last_used) < self.idle_evict_after;
            if !should_keep {
                evicted.push(*peer_id);
            }
            should_keep
        });
        if !evicted.is_empty() {
            self.idle_evictions_total
                .fetch_add(evicted.len() as u64, Ordering::Relaxed);
        }
        evicted
    }

    fn record_disconnected(&self, peer_id: &AntPeerId) {
        let Ok(mut inner) = self.inner.lock() else {
            error!("connection pool map poisoned while removing disconnected peer");
            return;
        };
        inner.peers.remove(peer_id);
    }

    fn record_establish_failure(&self) {
        self.establish_failures_total
            .fetch_add(1, Ordering::Relaxed);
    }

    fn snapshot(&self) -> ConnectionPoolDiagnosticsSnapshot {
        let active_count = match self.inner.lock() {
            Ok(inner) => inner.peers.len(),
            Err(e) => {
                error!("connection pool diagnostics poisoned: {e}");
                0
            }
        };

        ConnectionPoolDiagnosticsSnapshot {
            active_count,
            max_connections: self.max_connections,
            idle_evict_after_secs: self.idle_evict_after.as_secs(),
            idle_evictions_total: self.idle_evictions_total.load(Ordering::Relaxed),
            lru_evictions_total: self.lru_evictions_total.load(Ordering::Relaxed),
            establish_failures_total: self.establish_failures_total.load(Ordering::Relaxed),
        }
    }

    fn enforce_lru_cap_locked(
        &self,
        inner: &mut HashMap<AntPeerId, PooledConnection>,
    ) -> Vec<AntPeerId> {
        let excess = inner.len().saturating_sub(self.max_connections);
        if excess == 0 {
            return Vec::new();
        }

        let mut entries: Vec<(AntPeerId, Instant)> = inner
            .iter()
            .map(|(peer_id, pooled)| (*peer_id, pooled.last_used))
            .collect();
        entries.sort_by_key(|(_, last_used)| *last_used);

        let mut evicted = Vec::with_capacity(excess);
        for (peer_id, _) in entries.into_iter().take(excess) {
            if inner.remove(&peer_id).is_some() {
                evicted.push(peer_id);
            }
        }
        if !evicted.is_empty() {
            self.lru_evictions_total
                .fetch_add(evicted.len() as u64, Ordering::Relaxed);
        }
        evicted
    }
}

/// Snapshot of one stream in the ant-quic → gossip receive pump.
#[derive(Debug, Clone, Serialize)]
pub struct RecvPumpStreamSnapshot {
    /// Frames observed by the receive pump for this stream.
    pub produced_total: u64,
    /// Frames successfully queued for the gossip runtime dispatcher.
    pub enqueued_total: u64,
    /// Frames dequeued by the gossip runtime dispatcher.
    pub dequeued_total: u64,
    /// Frames dropped because the bounded receive queue was full.
    pub dropped_full: u64,
    /// Recoverable control frames (IHAVE/IWANT/AntiEntropy) proactively shed
    /// while the queue was near-full, to preserve data (EAGER) delivery
    /// (ADR 0013). Distinct from `dropped_full`: an intentional, recoverable
    /// shed, not a hard data loss.
    pub shed_priority: u64,
    /// Frames dropped because the receive queue was closed.
    pub dropped_closed: u64,
    /// Most recently sampled queue depth.
    pub latest_depth: u64,
    /// Maximum sampled queue depth.
    pub max_depth: u64,
    /// Queue capacity.
    pub capacity: u64,
    /// Maximum sampled dwell time between enqueue and dequeue.
    pub max_dwell_ms: u64,
    /// Average sampled dwell time between enqueue and dequeue.
    pub avg_dwell_ms: u64,
    /// Produced frames per second since this node started.
    pub producer_per_sec: f64,
    /// Dequeued frames per second since this node started.
    pub consumer_per_sec: f64,
}

/// Per-peer producer/drop counters in the ant-quic → gossip receive pump.
#[derive(Debug, Clone, Default, Serialize)]
pub struct RecvPumpPeerSnapshot {
    pub pubsub_produced: u64,
    pub membership_produced: u64,
    pub bulk_produced: u64,
    pub pubsub_dropped_full: u64,
    pub membership_dropped_full: u64,
    pub bulk_dropped_full: u64,
}

/// Transport-layer diagnostics snapshot for the #368 connection-zombie hunt.
///
/// The load-bearing signal is `active_connections` (ant-quic's live QUIC
/// connection objects) versus `x0x_visible_peers` (peers x0x's map still
/// tracks): the gap is zombie/duplicate connections that nothing reaps,
/// each pinning its 16 MiB receive-window quota and send-window state.
#[derive(Debug, Clone, Default, Serialize)]
pub struct TransportDiagnosticsSnapshot {
    /// Live ant-quic connection objects (includes any x0x has lost track of).
    pub active_connections: u64,
    /// Distinct peers x0x still tracks as connected.
    pub x0x_visible_peers: u64,
    /// Per-peer connection entries as x0x/ant-quic track them
    /// (peer id hex, remote address) — same peer appearing under multiple
    /// addresses is the duplicate/replacement signature.
    pub peer_entries: Vec<TransportPeerEntry>,
    /// Cumulative successful connection establishments.
    pub successful_connections: u64,
    /// Cumulative failed connection establishments.
    pub failed_connections: u64,
    /// Cumulative NAT traversal attempts / successes.
    pub nat_traversal_attempts: u64,
    pub nat_traversal_successes: u64,
    /// Connections established via coordinated hole-punch (ant-quic 0.27.47
    /// honest-counter scheme, #398): unlike `nat_traversal_successes` this
    /// counts only TraversalMethod::HolePunch/PortPrediction outcomes.
    #[serde(default)]
    pub holepunched_connections: u64,
    /// Cumulative direct (no relay/coordinator) connections.
    pub direct_connections: u64,
    /// Cumulative relayed connections.
    pub relayed_connections: u64,
    /// Bootstrap nodes currently connected / configured.
    pub connected_bootstrap_nodes: u64,
    pub total_bootstrap_nodes: u64,
    /// Average NAT coordination time, milliseconds.
    pub average_coordination_time_ms: u64,
    /// Connection-churn counters (#368 gate 2): dial direction,
    /// redials-of-connected, generation replace/close lifecycle.
    pub churn: Option<ChurnSnapshot>,
    /// Proto-level open connection count including draining/retained
    /// generations (ant-quic 0.27.42 `quic_open_connections`). Climbing
    /// here while `active_connections` stays flat = proto Connections
    /// retained per generation by a held handle — the #368 gate-4 signal.
    pub quic_open_connections: u64,
    /// Per-peer reader-task handles currently tracked (summed over peers).
    pub reader_handle_count: u64,
    /// Per-peer activity records.
    pub peer_activity_count: u64,
    /// Connected-peers map entries.
    pub connected_peers_map_len: u64,
    /// Proto-level buffered bytes summed over every live + draining
    /// connection (#368 gate 5). `send_unacked`+`recv_buffered` tracking
    /// RSS growth = quinn buffers on live/draining connections (fix:
    /// reader/recv-pump back-pressure, drain speed, windows); flat+tiny =
    /// residue outside quinn.
    pub send_unacked_bytes: u64,
    /// Receive-side assembler backlog summed over open recv streams.
    pub recv_buffered_bytes: u64,
    /// Open receive streams currently holding unread buffered bytes.
    pub recv_streams_with_unread: u64,
    /// Live + draining proto connections counted by the totals above.
    pub connections_counted: u64,
    /// #368 fix signature (ant-quic 0.27.44): connections closed by the
    /// readerless-orphan invariant/janitor. > 0 under churn = the fix is
    /// catching orphans instead of letting them pin datagrams.
    pub orphan_connections_closed: u64,
}

/// One x0x-visible connection entry for
/// [`TransportDiagnosticsSnapshot::peer_entries`].
#[derive(Debug, Clone, Serialize)]
pub struct TransportPeerEntry {
    /// Peer id as hex.
    pub peer_id: String,
    /// Remote transport address (`ip:port`, or a scheme-prefixed constrained
    /// transport).
    pub remote_addr: String,
}

impl TransportDiagnosticsSnapshot {
    fn from_parts(stats: &ant_quic::EndpointStats, conns: &[ant_quic::PeerConnection]) -> Self {
        Self {
            active_connections: u64::try_from(stats.active_connections).unwrap_or(u64::MAX),
            x0x_visible_peers: u64::try_from(conns.len()).unwrap_or(u64::MAX),
            peer_entries: conns
                .iter()
                .map(|c| TransportPeerEntry {
                    peer_id: hex::encode(c.peer_id.0),
                    remote_addr: c.remote_addr.to_string(),
                })
                .collect(),
            successful_connections: stats.successful_connections,
            failed_connections: stats.failed_connections,
            nat_traversal_attempts: stats.nat_traversal_attempts,
            nat_traversal_successes: stats.nat_traversal_successes,
            holepunched_connections: stats.holepunched_connections,
            direct_connections: stats.direct_connections,
            relayed_connections: stats.relayed_connections,
            connected_bootstrap_nodes: u64::try_from(stats.connected_bootstrap_nodes)
                .unwrap_or(u64::MAX),
            total_bootstrap_nodes: u64::try_from(stats.total_bootstrap_nodes).unwrap_or(u64::MAX),
            average_coordination_time_ms: u64::try_from(
                stats.average_coordination_time.as_millis(),
            )
            .unwrap_or(u64::MAX),
            churn: None,
            quic_open_connections: 0,
            reader_handle_count: 0,
            peer_activity_count: 0,
            connected_peers_map_len: 0,
            send_unacked_bytes: 0,
            recv_buffered_bytes: 0,
            recv_streams_with_unread: 0,
            connections_counted: 0,
            orphan_connections_closed: 0,
        }
    }
}
/// Snapshot of ant-quic → gossip receive-pump diagnostics.
#[derive(Debug, Clone, Serialize)]
pub struct RecvPumpDiagnosticsSnapshot {
    /// Seconds since the diagnostics counters were created.
    pub uptime_secs: u64,
    pub pubsub: RecvPumpStreamSnapshot,
    pub membership: RecvPumpStreamSnapshot,
    pub bulk: RecvPumpStreamSnapshot,
    pub per_peer: BTreeMap<String, RecvPumpPeerSnapshot>,
}

#[derive(Debug, Default)]
struct RecvPumpStreamDiagnostics {
    produced_total: std::sync::atomic::AtomicU64,
    enqueued_total: std::sync::atomic::AtomicU64,
    dequeued_total: std::sync::atomic::AtomicU64,
    dropped_full: std::sync::atomic::AtomicU64,
    shed_priority: std::sync::atomic::AtomicU64,
    dropped_closed: std::sync::atomic::AtomicU64,
    latest_depth: std::sync::atomic::AtomicU64,
    max_depth: std::sync::atomic::AtomicU64,
    capacity: std::sync::atomic::AtomicU64,
    max_dwell_ms: std::sync::atomic::AtomicU64,
    total_dwell_ms: std::sync::atomic::AtomicU64,
}

impl RecvPumpStreamDiagnostics {
    fn record_produced(&self, depth: usize, capacity: usize) {
        self.produced_total
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.record_depth(depth, capacity);
    }

    fn record_enqueued(&self, depth: usize, capacity: usize) {
        self.enqueued_total
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.record_depth(depth, capacity);
    }

    fn record_dropped_full(&self, depth: usize, capacity: usize) {
        self.dropped_full
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.record_depth(depth, capacity);
    }

    fn record_shed_priority(&self, depth: usize, capacity: usize) {
        self.shed_priority
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.record_depth(depth, capacity);
    }

    fn record_dropped_closed(&self, depth: usize, capacity: usize) {
        self.dropped_closed
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.record_depth(depth, capacity);
    }

    fn record_dequeued(&self, dwell: Duration) {
        self.dequeued_total
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dwell_ms = duration_to_u64_ms(dwell);
        self.total_dwell_ms
            .fetch_add(dwell_ms, std::sync::atomic::Ordering::Relaxed);
        self.max_dwell_ms
            .fetch_max(dwell_ms, std::sync::atomic::Ordering::Relaxed);
    }

    fn record_depth(&self, depth: usize, capacity: usize) {
        let depth = usize_to_u64_saturating(depth);
        let capacity = usize_to_u64_saturating(capacity);
        self.latest_depth
            .store(depth, std::sync::atomic::Ordering::Relaxed);
        self.max_depth
            .fetch_max(depth, std::sync::atomic::Ordering::Relaxed);
        self.capacity
            .store(capacity, std::sync::atomic::Ordering::Relaxed);
    }

    fn snapshot(&self, uptime: Duration) -> RecvPumpStreamSnapshot {
        let produced_total = self
            .produced_total
            .load(std::sync::atomic::Ordering::Relaxed);
        let enqueued_total = self
            .enqueued_total
            .load(std::sync::atomic::Ordering::Relaxed);
        let dequeued_total = self
            .dequeued_total
            .load(std::sync::atomic::Ordering::Relaxed);
        let total_dwell_ms = self
            .total_dwell_ms
            .load(std::sync::atomic::Ordering::Relaxed);
        let elapsed = uptime.as_secs_f64();
        let rate = |count: u64| {
            if elapsed > 0.0 {
                count as f64 / elapsed
            } else {
                0.0
            }
        };
        RecvPumpStreamSnapshot {
            produced_total,
            enqueued_total,
            dequeued_total,
            dropped_full: self.dropped_full.load(std::sync::atomic::Ordering::Relaxed),
            shed_priority: self
                .shed_priority
                .load(std::sync::atomic::Ordering::Relaxed),
            dropped_closed: self
                .dropped_closed
                .load(std::sync::atomic::Ordering::Relaxed),
            latest_depth: self.latest_depth.load(std::sync::atomic::Ordering::Relaxed),
            max_depth: self.max_depth.load(std::sync::atomic::Ordering::Relaxed),
            capacity: self.capacity.load(std::sync::atomic::Ordering::Relaxed),
            max_dwell_ms: self.max_dwell_ms.load(std::sync::atomic::Ordering::Relaxed),
            avg_dwell_ms: total_dwell_ms.checked_div(dequeued_total).unwrap_or(0),
            producer_per_sec: rate(produced_total),
            consumer_per_sec: rate(dequeued_total),
        }
    }
}

#[derive(Debug, Default, Clone)]
struct RecvPumpPeerCounters {
    pubsub_produced: u64,
    membership_produced: u64,
    bulk_produced: u64,
    pubsub_dropped_full: u64,
    membership_dropped_full: u64,
    bulk_dropped_full: u64,
}

impl RecvPumpPeerCounters {
    fn produced(&mut self, stream_type: GossipStreamType) {
        match stream_type {
            GossipStreamType::PubSub => {
                self.pubsub_produced = self.pubsub_produced.saturating_add(1)
            }
            GossipStreamType::Membership => {
                self.membership_produced = self.membership_produced.saturating_add(1);
            }
            GossipStreamType::Bulk => self.bulk_produced = self.bulk_produced.saturating_add(1),
        }
    }

    fn dropped_full(&mut self, stream_type: GossipStreamType) {
        match stream_type {
            GossipStreamType::PubSub => {
                self.pubsub_dropped_full = self.pubsub_dropped_full.saturating_add(1);
            }
            GossipStreamType::Membership => {
                self.membership_dropped_full = self.membership_dropped_full.saturating_add(1);
            }
            GossipStreamType::Bulk => {
                self.bulk_dropped_full = self.bulk_dropped_full.saturating_add(1);
            }
        }
    }

    fn snapshot(&self) -> RecvPumpPeerSnapshot {
        RecvPumpPeerSnapshot {
            pubsub_produced: self.pubsub_produced,
            membership_produced: self.membership_produced,
            bulk_produced: self.bulk_produced,
            pubsub_dropped_full: self.pubsub_dropped_full,
            membership_dropped_full: self.membership_dropped_full,
            bulk_dropped_full: self.bulk_dropped_full,
        }
    }
}

#[derive(Debug)]
struct RecvPumpDiagnostics {
    started_at: Instant,
    pubsub: RecvPumpStreamDiagnostics,
    membership: RecvPumpStreamDiagnostics,
    bulk: RecvPumpStreamDiagnostics,
    per_peer: Mutex<HashMap<AntPeerId, RecvPumpPeerCounters>>,
}

impl RecvPumpDiagnostics {
    fn new() -> Self {
        Self {
            started_at: Instant::now(),
            pubsub: RecvPumpStreamDiagnostics::default(),
            membership: RecvPumpStreamDiagnostics::default(),
            bulk: RecvPumpStreamDiagnostics::default(),
            per_peer: Mutex::new(HashMap::new()),
        }
    }

    fn stream(&self, stream_type: GossipStreamType) -> &RecvPumpStreamDiagnostics {
        match stream_type {
            GossipStreamType::PubSub => &self.pubsub,
            GossipStreamType::Membership => &self.membership,
            GossipStreamType::Bulk => &self.bulk,
        }
    }

    fn record_produced(
        &self,
        peer_id: AntPeerId,
        stream_type: GossipStreamType,
        depth: usize,
        capacity: usize,
    ) {
        self.stream(stream_type).record_produced(depth, capacity);
        self.with_peer(peer_id, |peer| peer.produced(stream_type));
    }

    fn record_enqueued(&self, stream_type: GossipStreamType, depth: usize, capacity: usize) {
        self.stream(stream_type).record_enqueued(depth, capacity);
    }

    fn record_dropped_full(
        &self,
        peer_id: AntPeerId,
        stream_type: GossipStreamType,
        depth: usize,
        capacity: usize,
    ) {
        self.stream(stream_type)
            .record_dropped_full(depth, capacity);
        self.with_peer(peer_id, |peer| peer.dropped_full(stream_type));
    }

    fn record_shed_priority(&self, stream_type: GossipStreamType, depth: usize, capacity: usize) {
        self.stream(stream_type)
            .record_shed_priority(depth, capacity);
    }

    fn record_dropped_closed(&self, stream_type: GossipStreamType, depth: usize, capacity: usize) {
        self.stream(stream_type)
            .record_dropped_closed(depth, capacity);
    }

    fn record_dequeued(&self, stream_type: GossipStreamType, dwell: Duration) {
        self.stream(stream_type).record_dequeued(dwell);
    }

    fn snapshot(&self) -> RecvPumpDiagnosticsSnapshot {
        let uptime = self.started_at.elapsed();
        let per_peer = match self.per_peer.lock() {
            Ok(guard) => guard
                .iter()
                .map(|(peer_id, counters)| (hex::encode(peer_id.0), counters.snapshot()))
                .collect(),
            Err(e) => {
                error!("receive pump peer diagnostics poisoned: {e}");
                BTreeMap::new()
            }
        };
        RecvPumpDiagnosticsSnapshot {
            uptime_secs: uptime.as_secs(),
            pubsub: self.pubsub.snapshot(uptime),
            membership: self.membership.snapshot(uptime),
            bulk: self.bulk.snapshot(uptime),
            per_peer,
        }
    }

    fn with_peer(&self, peer_id: AntPeerId, update: impl FnOnce(&mut RecvPumpPeerCounters)) {
        match self.per_peer.try_lock() {
            Ok(mut guard) => update(guard.entry(peer_id).or_default()),
            Err(TryLockError::WouldBlock) => {
                // Per-peer counters are diagnostics only; never let them become
                // a new receive-pump choke point under the saturation they are
                // meant to measure.
            }
            Err(TryLockError::Poisoned(e)) => error!("receive pump peer diagnostics poisoned: {e}"),
        }
    }
}

impl Default for RecvPumpDiagnostics {
    fn default() -> Self {
        Self::new()
    }
}

fn duration_to_u64_ms(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).ok().unwrap_or(u64::MAX)
}

fn usize_to_u64_saturating(value: usize) -> u64 {
    u64::try_from(value).ok().unwrap_or(u64::MAX)
}

/// Stream type byte for direct messages (distinct from gossip: 0, 1, 2).
pub const DIRECT_MESSAGE_STREAM_TYPE: u8 = 0x10;

/// Whether a raw delivery came from its claimed host's transport or relay injection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DirectIngress {
    Transport,
    Relay,
}

type DirectEvent = (AntPeerId, Bytes, DirectIngress);

/// Stream type byte for application-level relayed DMs (X0X-0070b).
/// Sits immediately above [`DIRECT_MESSAGE_STREAM_TYPE`] in the
/// reserved DM region. Older peers without the X0X-0070b receiver
/// handler hit the "Unknown stream type byte" path at the inbound
/// parser and drop the frame - wire-additive demux, forward-compat
/// clean.
pub const RELAYED_DM_STREAM_TYPE: u8 = 0x11;

/// Stream type byte for the gossip-plane hello handshake (issue #206).
///
/// Sits in x0x's control region above the DM bytes. Frame layout:
/// `[0x20][len: u8][plane_id: len bytes UTF-8]`. Older peers without this
/// receiver arm hit the "Unknown stream type byte" path at the inbound
/// parser and drop the frame — wire-additive demux, forward-compat clean
/// (same pattern as [`RELAYED_DM_STREAM_TYPE`]).
pub const PLANE_HELLO_STREAM_TYPE: u8 = 0x20;

/// Stream type byte for bounded on-connect revocation set-digest catch-up.
/// Older peers drop unknown control stream-type bytes cleanly and continue
/// receiving targeted snapshots through `RevocationSnapshotGate`.
pub const REVOCATION_SYNC_STREAM_TYPE: u8 = 0x21;

/// Hard upper bound on a wire frame carrying [`REVOCATION_SYNC_STREAM_TYPE`].
pub const MAX_REVOCATION_SYNC_FRAME_BYTES: usize = 64 * 1024;

pub(crate) type RevocationSyncEvent = (AntPeerId, u64, Bytes);

/// #1964 request 5: map a wire stream-type byte to the coarse bandwidth
/// kind the transport edge meters it under ([`BandwidthKind`]). This is
/// the full classification available with zero extra decoding — see the
/// [`bandwidth`] module docs for what rides which kind.
fn bandwidth_kind_from_type_byte(byte: u8) -> BandwidthKind {
    if saorsa_gossip_transport::GossipStreamType::from_byte(byte).is_some() {
        BandwidthKind::Gossip
    } else if byte == DIRECT_MESSAGE_STREAM_TYPE {
        BandwidthKind::Direct
    } else if byte == RELAYED_DM_STREAM_TYPE {
        BandwidthKind::Relay
    } else {
        BandwidthKind::Other
    }
}

/// Maximum plane-id length accepted on the wire (bytes of UTF-8).
pub const MAX_PLANE_ID_LEN: usize = 64;

/// Grace window for peers that never send a plane hello (legacy pre-#206
/// peers and open-plane embedders). A pending peer is admitted as legacy
/// after this elapses. New-code cross-plane peers present a mismatched hello
/// within milliseconds of connecting, long before grace expiry, so the grace
/// only ever gates truly legacy peers.
pub(crate) const PLANE_LEGACY_GRACE: Duration = Duration::from_secs(10);

/// How long a successful plane verification stays trusted across connection
/// generations (issue #206). Connection churn (mutual-dial supersedes,
/// proactive reconnects) replaces connections many times per minute under
/// load; a peer whose hello already matched our plane must not lose gossip
/// eligibility — and have its in-flight gossip frames (including DM-inbox
/// delivery) dropped — on every generation. A mismatched hello still refuses
/// the peer immediately and purges this cache; a plane change in practice
/// requires a daemon restart, well outside this window's risk envelope.
const PLANE_REVERIFY_TTL: Duration = Duration::from_secs(600);

/// How often the gatekeeper re-sends our plane hello to peers still Pending
/// (issue #206). The connect-time hello send is best-effort on a connection
/// that may still be settling; without a retry, one lost hello leaves both
/// sides Pending until [`PLANE_LEGACY_GRACE`] silently admits a NEW-code
/// cross-plane peer as legacy. Retrying every 2s gives ~4 further chances
/// inside the grace window, so legacy admission is reserved for peers that
/// genuinely never speak the hello protocol.
pub(crate) const PLANE_HELLO_RETRY_INTERVAL: Duration = Duration::from_secs(2);

/// Shared refusal text when `require_plane_hello` blocks a direct send
/// before the peer has cleared the plane hello handshake (issue #2528).
pub(crate) const PLANE_HELLO_REQUIRED_ERR: &str =
    "peer has not cleared plane hello under require_plane_hello";

/// True when `err` is the local `require_plane_hello` direct-send gate
/// refusal rather than a dead or zombie transport connection.
pub(crate) fn is_plane_hello_required_error(err: &NetworkError) -> bool {
    matches!(err, NetworkError::ConnectionFailed(msg) if msg.contains(PLANE_HELLO_REQUIRED_ERR))
}

/// Per-peer gossip-plane state, tracked only when plane isolation is
/// configured (`NetworkConfig::network_id` is `Some`).
///
/// Issue #1403: the legacy grace belongs to one connection generation.
/// [`Self::Pending`] and [`Self::LegacyCleared`] name the ant-quic
/// generation that they are for. Time while the peer is disconnected, or on
/// an earlier generation, never counts toward the grace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PlanePeerState {
    /// Connected; awaiting the peer's plane hello. Gossip to and from this
    /// peer is held until the peer is cleared.
    Pending {
        /// When the gate first saw `generation` pending (drives legacy
        /// grace).
        since: Instant,
        /// The live connection generation that this clock belongs to.
        generation: u64,
    },
    /// Plane verified: the peer's hello matched our plane. This holds for
    /// the peer, not for one generation (see [`PLANE_REVERIFY_TTL`]).
    Cleared,
    /// Admitted as legacy: `generation` stayed the transport winner, with
    /// no plane hello, for [`PLANE_LEGACY_GRACE`]. A new generation is
    /// gated again.
    LegacyCleared {
        /// The connection generation that served the grace.
        generation: u64,
    },
}

/// The plane gate's receiver on the peer-lifecycle stream (#1403 R2).
type PlaneLifecycleReceiver = broadcast::Receiver<(AntPeerId, ant_quic::PeerLifecycleEvent)>;

/// Validate a gossip-plane identifier (issue #206).
///
/// Plane ids ride the plane-hello frame length-prefixed with a `u8`, so they
/// are bounded to [`MAX_PLANE_ID_LEN`] bytes of UTF-8. The character set is
/// deliberately boring — ASCII alphanumerics plus `.`, `-`, `_` — so ids can
/// double as config tokens, log labels, and future DNS-safe names.
///
/// # Errors
///
/// Returns a human-readable reason when the id is empty, too long, or
/// contains characters outside the allowed set.
pub fn validate_plane_id(id: &str) -> Result<(), String> {
    if id.is_empty() {
        return Err("plane id must not be empty".to_string());
    }
    if id.len() > MAX_PLANE_ID_LEN {
        return Err(format!(
            "plane id exceeds {MAX_PLANE_ID_LEN} bytes ({} given)",
            id.len()
        ));
    }
    if let Some(bad) = id
        .chars()
        .find(|c| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')))
    {
        return Err(format!("plane id contains invalid character {bad:?}"));
    }
    Ok(())
}

/// X0X-0070b: triple shipped on the inbound RelayedDm channel.
///
/// 1. `AntPeerId` - the ant-quic PeerId of the *relay* peer (the QUIC
///    peer that sent us these bytes). Equals the relay's `MachineId`.
/// 2. `[u8; 32]` - the wire-prefix `AgentId` carried in front of the
///    postcard body (also the relay's identity; mirrors the direct-DM
///    prefix shape).
/// 3. `crate::peer_relay::RelayedDm` - the parsed envelope. The
///    *original* sender's identity lives inside
///    `relayed.header.sender_agent_id`, trust-anchored by the header's
///    ML-DSA-65 signature (which, since #437, also binds the carried
///    inner payload via `inner_digest`), not by the wire prefix.
pub type RelayedDmEvent = (AntPeerId, [u8; 32], crate::peer_relay::RelayedDm);

const CHANNEL_PRESSURE_INFO_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ChannelPressureKey {
    channel_name: &'static str,
    stream_name: &'static str,
}

#[derive(Debug, Default)]
struct ChannelPressureInfoLimiter {
    last_info_at: Mutex<HashMap<ChannelPressureKey, Instant>>,
}

impl ChannelPressureInfoLimiter {
    fn should_emit(&self, key: ChannelPressureKey, now: Instant, interval: Duration) -> bool {
        match self.last_info_at.lock() {
            Ok(mut guard) => {
                let should_emit = guard
                    .get(&key)
                    .is_none_or(|last| now.saturating_duration_since(*last) >= interval);
                if should_emit {
                    guard.insert(key, now);
                }
                should_emit
            }
            Err(e) => {
                error!("receive forward pressure info limiter poisoned: {e}");
                true
            }
        }
    }
}

static CHANNEL_PRESSURE_INFO_LIMITER: OnceLock<ChannelPressureInfoLimiter> = OnceLock::new();
static CHANNEL_PRESSURE_WARN_LIMITER: OnceLock<ChannelPressureInfoLimiter> = OnceLock::new();
static CHANNEL_DROP_WARN_LIMITER: OnceLock<ChannelPressureInfoLimiter> = OnceLock::new();

fn channel_pressure_info_limiter() -> &'static ChannelPressureInfoLimiter {
    CHANNEL_PRESSURE_INFO_LIMITER.get_or_init(ChannelPressureInfoLimiter::default)
}

/// Rate limiter for the per-call ">80% full" pressure WARN.
///
/// Before ADR 0009 the producer was back-pressured by `mpsc::Sender::send().await`,
/// which naturally bounded the WARN call rate to roughly the consumer drain rate.
/// Under the new `try_send` policy on PubSub the producer is no longer throttled,
/// so a sustained slow-consumer event would fire this WARN once per
/// `forward_gossip_payload` call (i.e. at producer rate). The pressure WARN is
/// kept as the operator cue but is now rate-limited per (channel, stream) so it
/// surfaces a regime change rather than spamming the journal under steady
/// pressure. The authoritative steady-state signals are
/// `recv_pump.<stream>.{producer_per_sec, consumer_per_sec, max_depth, dropped_full}`.
fn channel_pressure_warn_limiter() -> &'static ChannelPressureInfoLimiter {
    CHANNEL_PRESSURE_WARN_LIMITER.get_or_init(ChannelPressureInfoLimiter::default)
}

/// Rate limiter for the per-frame "dropping PubSub frame" WARN.
///
/// Without rate-limiting, the drop WARN fires once per dropped frame at the
/// producer rate. Under sustained PubSub saturation that produces tens of
/// drops per second per peer, the WARN volume itself becomes an operational
/// problem — journald takes the brunt and the authoritative `dropped_full`
/// counter signal is buried in noise. The actual operator signal is the
/// counter; the WARN is just a "look here" cue and should be sparse.
fn channel_drop_warn_limiter() -> &'static ChannelPressureInfoLimiter {
    CHANNEL_DROP_WARN_LIMITER.get_or_init(ChannelPressureInfoLimiter::default)
}

fn channel_pressure_key(
    channel_name: &'static str,
    stream_type: Option<GossipStreamType>,
) -> ChannelPressureKey {
    let stream_name = match stream_type {
        Some(GossipStreamType::PubSub) => "pubsub",
        Some(GossipStreamType::Membership) => "membership",
        Some(GossipStreamType::Bulk) => "bulk",
        None => "none",
    };
    ChannelPressureKey {
        channel_name,
        stream_name,
    }
}

fn channel_pressure_exceeds_half(available: usize, max: usize) -> bool {
    available.saturating_mul(2) < max
}

fn channel_pressure_exceeds_warn_threshold(available: usize, max: usize) -> bool {
    available.saturating_mul(5) < max
}

/// True when the PubSub forward channel is more than 90% full, i.e.
/// `available < max/10` (on the production 10k channel that is >9000 used; on
/// small channels integer rounding makes it slightly stricter). Above this the
/// recv pump proactively sheds recoverable control frames (IHAVE/IWANT/AntiEntropy)
/// before they consume the last slots, preserving data (EAGER) delivery
/// (ADR 0013). Refines ADR 0009's flat PubSub try_send/drop policy into a
/// priority-aware shed; the kind-peek is gated on this threshold so the
/// steady-state hot path pays no decode cost.
fn channel_pressure_exceeds_shed_threshold(available: usize, max: usize) -> bool {
    available.saturating_mul(10) < max
}

/// ADR 0013: PubSub frame kinds that are safe to shed under near-overload
/// because they are recoverable by PlumTree's lazy-push recovery. EAGER (data)
/// and tree-maintenance frames (Prune/Graft) are never shed here.
fn is_pubsub_shed_eligible(kind: saorsa_gossip_types::MessageKind) -> bool {
    use saorsa_gossip_types::MessageKind;
    matches!(
        kind,
        MessageKind::IHave | MessageKind::IWant | MessageKind::AntiEntropy
    )
}

/// #810: resolves a PubSub frame's `TopicId` to its admission priority at the
/// receive pump, so the proactive control-frame shed can exempt Critical
/// topics. Wired by the gossip runtime once `PubSubManager` (and its priority
/// registry) exists; while unset the pump keeps the pre-#810 behaviour for
/// every topic.
#[derive(Clone)]
pub(crate) struct PubsubTopicPriorityResolver(
    Arc<dyn Fn(&saorsa_gossip_types::TopicId) -> saorsa_gossip_types::TopicPriority + Send + Sync>,
);

impl PubsubTopicPriorityResolver {
    pub(crate) fn new(
        resolve: impl Fn(&saorsa_gossip_types::TopicId) -> saorsa_gossip_types::TopicPriority
            + Send
            + Sync
            + 'static,
    ) -> Self {
        Self(Arc::new(resolve))
    }

    fn resolve(&self, topic: &saorsa_gossip_types::TopicId) -> saorsa_gossip_types::TopicPriority {
        (self.0)(topic)
    }
}

impl std::fmt::Debug for PubsubTopicPriorityResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PubsubTopicPriorityResolver")
    }
}

/// #810: true when an already-eligible pressured control frame's topic
/// resolves Critical through the shared resolver slot. The slot is read
/// lazily per frame (the receiver task is spawned before the runtime fills
/// it), a missing resolver keeps the pre-#810 behaviour for every topic, and
/// a structurally uninspectable header falls back to Normal — the shed
/// decision itself never depended on that inspection pre-#810.
fn is_critical_pubsub_control(
    data: &[u8],
    topic_priority: Option<&Arc<OnceLock<PubsubTopicPriorityResolver>>>,
) -> bool {
    let Some(slot) = topic_priority else {
        return false;
    };
    let Some(resolver) = slot.get() else {
        return false;
    };
    let Some(header) = saorsa_gossip_pubsub::inspect_message_header(data) else {
        return false;
    };
    resolver.resolve(&header.topic) == saorsa_gossip_types::TopicPriority::Critical
}

fn channel_depth<T>(tx: &mpsc::Sender<T>) -> usize {
    tx.max_capacity().saturating_sub(tx.capacity())
}

/// The x0x network node.
///
/// This wraps ant-quic's Node with x0x-specific functionality
/// including peer cache management and configuration.
fn warn_forward_channel_pressure<T>(
    tx: &mpsc::Sender<T>,
    peer_id: AntPeerId,
    stream_type: Option<GossipStreamType>,
    channel_name: &'static str,
) {
    let available = tx.capacity();
    let max = tx.max_capacity();
    let used = max.saturating_sub(available);
    let used_pct = (used.saturating_mul(100)) / max.max(1);
    if channel_pressure_exceeds_half(available, max)
        && channel_pressure_info_limiter().should_emit(
            channel_pressure_key(channel_name, stream_type),
            Instant::now(),
            CHANNEL_PRESSURE_INFO_INTERVAL,
        )
    {
        info!(
            available,
            used,
            max,
            used_pct,
            peer = ?peer_id,
            stream = ?stream_type,
            channel = channel_name,
            "[1/6 network] receive forward channel >50% full — watch back-pressure trend before ant-quic recv drain"
        );
    }
    if channel_pressure_exceeds_warn_threshold(available, max)
        && channel_pressure_warn_limiter().should_emit(
            channel_pressure_key(channel_name, stream_type),
            Instant::now(),
            CHANNEL_PRESSURE_INFO_INTERVAL,
        )
    {
        warn!(
            available,
            used,
            max,
            used_pct,
            peer = %crate::logging::LogTransportPeerId::from(&peer_id),
            stream = ?stream_type,
            channel = channel_name,
            "[1/6 network] receive forward channel >80% full — back-pressure active before ant-quic recv drain (rate-limited; see recv_pump.<stream>.{{producer_per_sec, consumer_per_sec, max_depth, dropped_full}} for steady-state)"
        );
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ForwardGossipOutcome {
    Enqueued,
    DroppedFull,
    /// A recoverable PubSub control frame was proactively shed under
    /// near-overload to preserve EAGER delivery (ADR 0013). Like
    /// `DroppedFull`, the recv pump skips it; counted in `shed_priority`.
    Shed,
}

/// #378 fix D: byte-capped spill forwarder for DM-class events.
///
/// The single global `spawn_receiver` task must never `send().await` a full
/// bounded channel — that head-of-line stalls ingest for every class at once
/// (the measured failure: a slow DM consumer froze PubSub/membership drain,
/// which backed up ant-quic's `data_tx`, which stalled every per-connection
/// reader). DMs are lossless (ADR 0030 durable retries make drops recoverable
/// but expensive), so instead of dropping on full we spill into an unbounded
/// queue drained by a dedicated task that alone absorbs the bounded channel's
/// backpressure. The spill is byte-capped: beyond `max_bytes` the *incoming*
/// message is dropped with a loud rate-limited warning and a counter — at that
/// point the consumer has been wedged long enough that unbounded queueing
/// would only convert an incident into an OOM.
struct DmSpillForwarder<T> {
    tx: mpsc::UnboundedSender<(usize, T)>,
    queued_bytes: Arc<std::sync::atomic::AtomicUsize>,
    dropped_over_cap: Arc<std::sync::atomic::AtomicU64>,
    max_bytes: usize,
    name: &'static str,
}

impl<T: Send + 'static> DmSpillForwarder<T> {
    fn spawn(out: mpsc::Sender<T>, name: &'static str, max_bytes: usize) -> Self {
        let (tx, mut rx) = mpsc::unbounded_channel::<(usize, T)>();
        let queued_bytes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let dropped_over_cap = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let queued_for_task = Arc::clone(&queued_bytes);
        tokio::spawn(async move {
            while let Some((size, event)) = rx.recv().await {
                queued_for_task.fetch_sub(size, std::sync::atomic::Ordering::Relaxed);
                // Blocking here is the point: only this task waits on the
                // bounded consumer channel; the global receive pump never does.
                if out.send(event).await.is_err() {
                    debug!("DM spill forwarder: downstream channel closed, exiting");
                    break;
                }
            }
        });
        Self {
            tx,
            queued_bytes,
            dropped_over_cap,
            max_bytes,
            name,
        }
    }

    /// Non-blocking enqueue. Returns `false` only when the downstream task is
    /// gone (channel closed) — the caller treats that like the old fatal path.
    fn forward(&self, event: T, size: usize) -> bool {
        let queued = self.queued_bytes.load(std::sync::atomic::Ordering::Relaxed);
        if queued.saturating_add(size) > self.max_bytes {
            let dropped = self
                .dropped_over_cap
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                + 1;
            if channel_drop_warn_limiter().should_emit(
                channel_pressure_key(self.name, None),
                Instant::now(),
                CHANNEL_PRESSURE_INFO_INTERVAL,
            ) {
                warn!(
                    channel = self.name,
                    queued_bytes = queued,
                    max_bytes = self.max_bytes,
                    dropped_over_cap = dropped,
                    "[1/6 network] DM spill queue over byte cap; dropping incoming \
                     message (durable senders retry; rate-limited)"
                );
            }
            return true;
        }
        self.queued_bytes
            .fetch_add(size, std::sync::atomic::Ordering::Relaxed);
        self.tx.send((size, event)).is_ok()
    }
}

/// Byte cap for each DM spill queue (#378 fix D). Sized to absorb a full
/// 16 MiB direct-message plus sustained burst without risking process memory.
const DM_SPILL_MAX_BYTES: usize = 64 * 1024 * 1024;

#[allow(clippy::too_many_arguments)] // matches the targeted allow used in named_groups.rs
async fn forward_gossip_payload(
    tx: &mpsc::Sender<GossipPayload>,
    peer_id: AntPeerId,
    stream_type: GossipStreamType,
    payload: Bytes,
    session: Option<AuthenticatedSession>,
    channel_name: &'static str,
    diagnostics: &RecvPumpDiagnostics,
    topic_priority: Option<&Arc<OnceLock<PubsubTopicPriorityResolver>>>,
) -> Result<ForwardGossipOutcome, mpsc::error::SendError<GossipPayload>> {
    warn_forward_channel_pressure(tx, peer_id, Some(stream_type), channel_name);
    let max = tx.max_capacity();
    diagnostics.record_produced(peer_id, stream_type, channel_depth(tx), max);
    let message = GossipPayload {
        peer_id,
        data: payload,
        enqueued_at: Instant::now(),
        session,
    };

    // #378 fix D: NO gossip class may block the single global receive pump.
    // PubSub keeps its shed-priority policy; Membership/Bulk (SWIM, anti-entropy
    // — epidemic protocols that retransmit) fall through to the same try_send
    // tail below, recording `dropped_full` instead of stalling every other
    // class behind one full channel. Direct/relayed DM never reach this
    // function (they have a lossless spill forwarder in `spawn_receiver`).
    if stream_type == GossipStreamType::PubSub {
        // ADR 0013 + #810: under near-overload (>90% full, available <
        // max/10), proactively shed recoverable control frames (IHAVE/IWANT/
        // AntiEntropy) so the last slots stay available for data (EAGER) —
        // EXCEPT when the frame's topic is Critical: sender-side `ShedNormal`
        // already protects Critical control on the wire, and dropping the
        // receiver-side IHAVE/IWANT repair under saturation would re-open the
        // #807 black hole. The kind peek runs only after the shed threshold
        // (or after `try_send` reports Full), so the steady-state path keeps
        // ADR 0009's flat try_send behavior with no decode cost. Kind
        // eligibility keeps the cheap pre-#810 peek; the structural topic
        // inspection only runs for already-eligible frames, and a frame whose
        // header will not inspect falls back to the pre-#810 Normal treatment
        // (review item 3). `bus_dispatched` is recorded later from the header
        // inspection `handle_incoming` already performs. A closed channel is
        // not a `bus_dropped` event.
        let under_pressure = channel_pressure_exceeds_shed_threshold(tx.capacity(), max);
        let peeked_kind = if under_pressure {
            saorsa_gossip_pubsub::peek_message_kind(&message.data)
        } else {
            None
        };
        if under_pressure
            && peeked_kind.is_some_and(is_pubsub_shed_eligible)
            && !is_critical_pubsub_control(&message.data, topic_priority)
        {
            let depth = channel_depth(tx);
            diagnostics.record_shed_priority(stream_type, depth, max);
            if let Some(kind) = peeked_kind {
                crate::gossip::per_kind::per_kind_counters().record_bus_dropped(kind);
            }
            if channel_drop_warn_limiter().should_emit(
                channel_pressure_key(channel_name, Some(stream_type)),
                Instant::now(),
                CHANNEL_PRESSURE_INFO_INTERVAL,
            ) {
                warn!(
                    peer = %crate::logging::LogTransportPeerId::from(&peer_id),
                    stream = ?stream_type,
                    channel = channel_name,
                    depth,
                    max,
                    "[1/6 network] shedding recoverable PubSub control frame (channel >90% full) to preserve EAGER delivery (ADR 0013; rate-limited; see recv_pump.pubsub.shed_priority)"
                );
            }
            return Ok(ForwardGossipOutcome::Shed);
        }
        return match tx.try_send(message) {
            Ok(()) => {
                diagnostics.record_enqueued(stream_type, channel_depth(tx), max);
                Ok(ForwardGossipOutcome::Enqueued)
            }
            Err(mpsc::error::TrySendError::Full(returned)) => {
                let depth = channel_depth(tx);
                diagnostics.record_dropped_full(peer_id, stream_type, depth, max);
                let kind =
                    peeked_kind.or_else(|| saorsa_gossip_pubsub::peek_message_kind(&returned.data));
                if let Some(kind) = kind {
                    crate::gossip::per_kind::per_kind_counters().record_bus_dropped(kind);
                }
                if channel_drop_warn_limiter().should_emit(
                    channel_pressure_key(channel_name, Some(stream_type)),
                    Instant::now(),
                    CHANNEL_PRESSURE_INFO_INTERVAL,
                ) {
                    let dropped_full = diagnostics
                        .pubsub
                        .dropped_full
                        .load(std::sync::atomic::Ordering::Relaxed);
                    warn!(
                        peer = %crate::logging::LogTransportPeerId::from(&peer_id),
                        stream = ?stream_type,
                        channel = channel_name,
                        depth,
                        max,
                        dropped_full,
                        "[1/6 network] dropping PubSub frame because receive forward channel is full (rate-limited; see recv_pump.pubsub.dropped_full for total)"
                    );
                }
                Ok(ForwardGossipOutcome::DroppedFull)
            }
            Err(mpsc::error::TrySendError::Closed(message)) => {
                diagnostics.record_dropped_closed(stream_type, channel_depth(tx), max);
                Err(mpsc::error::SendError(message))
            }
        };
    }

    match tx.try_send(message) {
        Ok(()) => {
            diagnostics.record_enqueued(stream_type, channel_depth(tx), max);
            Ok(ForwardGossipOutcome::Enqueued)
        }
        Err(mpsc::error::TrySendError::Full(_message)) => {
            // A full Membership/Bulk channel previously blocked the global
            // receive pump here (`send().await`), head-of-line stalling DM and
            // PubSub ingest for the whole process (#378 fix D). SWIM and
            // anti-entropy are retransmitting epidemic protocols: dropping
            // under sustained overload is recoverable; stalling ingest is not.
            let depth = channel_depth(tx);
            diagnostics.record_dropped_full(peer_id, stream_type, depth, max);
            if channel_drop_warn_limiter().should_emit(
                channel_pressure_key(channel_name, Some(stream_type)),
                Instant::now(),
                CHANNEL_PRESSURE_INFO_INTERVAL,
            ) {
                warn!(
                    peer = %crate::logging::LogTransportPeerId::from(&peer_id),
                    stream = ?stream_type,
                    channel = channel_name,
                    depth,
                    max,
                    "[1/6 network] dropping gossip frame because receive forward channel is full \
                     (rate-limited; see recv_pump.*.dropped_full; protocol retransmits)"
                );
            }
            Ok(ForwardGossipOutcome::DroppedFull)
        }
        Err(mpsc::error::TrySendError::Closed(message)) => {
            diagnostics.record_dropped_closed(stream_type, channel_depth(tx), max);
            Err(mpsc::error::SendError(message))
        }
    }
}

async fn disconnect_pool_candidates(
    node: &LinkNode,
    event_sender: &broadcast::Sender<NetworkEvent>,
    connection_pool: &ConnectionPool,
    reconnect_suppressions: &Mutex<HashMap<[u8; 32], ReconnectSuppression>>,
    last_disconnect_reasons: &Mutex<HashMap<[u8; 32], DisconnectReason>>,
    peer_ids: Vec<AntPeerId>,
    reason: &'static str,
) {
    for peer_id in peer_ids {
        // Set the PoolEviction tombstone BEFORE the close so the ant-quic
        // peer-lifecycle `Closed` watcher observes it regardless of event
        // ordering, and so the NetworkEvent listener's PeerDisconnected
        // arm sees a non-transport reason. Without this, proactive redial
        // would immediately undo the LRU/idle eviction (review: "eviction
        // does not churn").
        if let Ok(mut map) = last_disconnect_reasons.lock() {
            map.insert(peer_id.0, DisconnectReason::PoolEviction);
        }
        if let Ok(mut map) = reconnect_suppressions.lock() {
            map.insert(
                peer_id.0,
                ReconnectSuppression {
                    reason: DisconnectReason::PoolEviction,
                    set_at: Instant::now(),
                },
            );
        }
        match node.disconnect(&peer_id).await {
            Ok(()) => {
                connection_pool.record_disconnected(&peer_id);
                let _ = event_sender.send(NetworkEvent::PeerDisconnected {
                    peer_id: peer_id.0,
                    reason: DisconnectReason::PoolEviction,
                });
                tracing::info!(
                    target: "x0x::connect",
                    peer_id_prefix = %hex_prefix(&peer_id.0, 4),
                    reason,
                    "connection pool evicted peer"
                );
            }
            Err(e) => {
                connection_pool.record_disconnected(&peer_id);
                tracing::debug!(
                    target: "x0x::connect",
                    peer_id_prefix = %hex_prefix(&peer_id.0, 4),
                    reason,
                    error = %e,
                    "connection pool eviction could not disconnect peer"
                );
            }
        }
    }
}

async fn run_connection_pool_eviction_sweep(
    node: &LinkNode,
    event_sender: &broadcast::Sender<NetworkEvent>,
    connection_pool: &ConnectionPool,
    reconnect_suppressions: &Mutex<HashMap<[u8; 32], ReconnectSuppression>>,
    last_disconnect_reasons: &Mutex<HashMap<[u8; 32], DisconnectReason>>,
    now: Instant,
) {
    let connected_peers = node
        .connected_peers()
        .await
        .into_iter()
        .map(|conn| (conn.peer_id, conn.last_activity))
        .collect();
    let lru_evicted = connection_pool.sync_connected_peers(connected_peers);
    disconnect_pool_candidates(
        node,
        event_sender,
        connection_pool,
        reconnect_suppressions,
        last_disconnect_reasons,
        lru_evicted,
        "lru",
    )
    .await;

    let idle_evicted = connection_pool.evict_idle(now);

    disconnect_pool_candidates(
        node,
        event_sender,
        connection_pool,
        reconnect_suppressions,
        last_disconnect_reasons,
        idle_evicted,
        "idle",
    )
    .await;
}

#[derive(Debug, Clone)]
pub struct NetworkNode {
    /// ant-quic P2P node (wrapped in `Arc<RwLock>` for shared async access).
    node: Arc<RwLock<Option<LinkNode>>>,
    /// Configuration for this node.
    config: NetworkConfig,
    /// Sender for broadcasting network events.
    event_sender: broadcast::Sender<NetworkEvent>,
    /// Receiver channel for PubSub gossip messages.
    recv_pubsub_tx: mpsc::Sender<GossipPayload>,
    recv_pubsub_rx: Arc<tokio::sync::Mutex<mpsc::Receiver<GossipPayload>>>,
    /// Receiver channel for membership gossip messages.
    recv_membership_tx: mpsc::Sender<GossipPayload>,
    recv_membership_rx: Arc<tokio::sync::Mutex<mpsc::Receiver<GossipPayload>>>,
    /// Receiver channel for Bulk gossip messages (presence beacons).
    recv_bulk_tx: mpsc::Sender<GossipPayload>,
    recv_bulk_rx: Arc<tokio::sync::Mutex<mpsc::Receiver<GossipPayload>>>,
    /// Diagnostics for the ant-quic → gossip receive pump.
    recv_pump_diagnostics: Arc<RecvPumpDiagnostics>,
    /// #810: TopicId→priority resolver consulted by the receive pump before
    /// it proactively sheds a recoverable PubSub control frame. Set once by
    /// the gossip runtime after `PubSubManager` (and its registry) exists.
    /// Shared via `Arc` (NetworkNode is Clone) and read lazily per pressured
    /// frame by the already-spawned receiver task — a spawn-time snapshot
    /// would always see it empty because the runtime is constructed later.
    pubsub_topic_priority: Arc<OnceLock<PubsubTopicPriorityResolver>>,
    /// #810 test-only: the exact resolver handle `spawn_receiver` moved
    /// into the pump task, so the wiring test observes the PUMP's captured
    /// local rather than re-deriving it. Set once at spawn.
    #[cfg(test)]
    receiver_captured_priority: Arc<OnceLock<Arc<OnceLock<PubsubTopicPriorityResolver>>>>,
    /// Connection-churn observation counters (#368 gate 2). Arc so the
    /// Clone derive shares state; fed by the spawn_observer task.
    churn: Arc<ChurnCounters>,
    /// #1964 request 5: process-lifetime transport byte counters + rolling
    /// rates. Arc so the Clone derive (and the spawned receive pump) shares
    /// one meter across every send funnel and the inbound demux.
    bandwidth: Arc<BandwidthCounters>,
    upload_cap: Arc<UploadCap>,
    /// Receiver channel for direct messages (separate from gossip).
    direct_tx: mpsc::Sender<DirectEvent>,
    direct_rx: Arc<tokio::sync::Mutex<mpsc::Receiver<DirectEvent>>>,
    /// Receiver channel for inbound [`crate::peer_relay::RelayedDm`]
    /// envelopes (X0X-0070b). Demuxed by [`RELAYED_DM_STREAM_TYPE`] at
    /// the wire layer; the consumer is the per-agent relay-DM handler
    /// in [`crate::Agent`]. Capacity is intentionally small - relayed
    /// DMs only fire on direct-DM failures that cross the relay
    /// threshold, so steady-state volume is near zero.
    relayed_dm_tx: mpsc::Sender<RelayedDmEvent>,
    relayed_dm_rx: Arc<tokio::sync::Mutex<mpsc::Receiver<RelayedDmEvent>>>,
    revocation_sync_tx: mpsc::Sender<RevocationSyncEvent>,
    revocation_sync_rx: Arc<tokio::sync::Mutex<mpsc::Receiver<RevocationSyncEvent>>>,
    plane_admitted_notify: Arc<tokio::sync::Notify>,
    /// Cached local peer ID (ant-quic PeerId).
    peer_id: AntPeerId,
    /// Key bound to that peer ID for signed adjacent-peer PubSub controls.
    transport_signing_key: TransportSigningKey,
    /// Bootstrap peer cache for recording connection outcomes.
    bootstrap_cache: Option<Arc<ant_quic::BootstrapCache>>,
    /// x0x-side connection pool tracking activity, caps, and idle eviction.
    connection_pool: Arc<ConnectionPool>,
    /// Bounded registry of live authenticated sessions, mapping ant's
    /// per-connection generations to SG session tokens (receive provenance
    /// and guarded egress admission). Entries retain their QUIC connection
    /// handle so a replacement connection can never alias a stable id.
    authenticated_sessions: Arc<Mutex<AuthenticatedSessions>>,
    /// Per-peer liveness repair locks. Prevents concurrent fanout and
    /// maintenance tasks from repeatedly disconnecting/reconnecting the same
    /// stale connection.
    liveness_locks: Arc<Mutex<HashMap<AntPeerId, Arc<tokio::sync::Mutex<()>>>>>,
    /// Last time a peer completed an app-level liveness check or reconnect.
    liveness_last_ready: Arc<Mutex<HashMap<AntPeerId, Instant>>>,
    /// Daemon-local cap for concurrent pre-send probe/reconnect work.
    liveness_repair_semaphore: Arc<Semaphore>,
    /// One re-dial record per peer that has been one-sided (#1419).
    one_sided_repairs: Arc<Mutex<HashMap<AntPeerId, OneSidedRepair>>>,
    /// One dial permit per peer, shared by the one-sided repair and the
    /// proactive reconnect scheduler (#1419). The holder is the only task
    /// that may dial. The permit stays held across the scheduler's cache
    /// wait and both of its dials, and across the repair dial.
    one_sided_dial_gate: Arc<Mutex<HashMap<AntPeerId, Arc<tokio::sync::Mutex<()>>>>>,
    /// True while a repair task is already running off the health refresher.
    /// The refresher still stores peer counts on every tick.
    one_sided_repair_inflight: Arc<AtomicBool>,
    /// The repair task shutdown must abort and join (#1419). The refresher
    /// does not await it. The slot and `shutdown_state.started` share this
    /// lock so a spawn cannot land after teardown has taken the handle.
    one_sided_repair_task: Arc<Mutex<Option<tokio::task::JoinHandle<()>>>>,
    /// Detached both-stale probe flights (#1419). A probe keeps running
    /// past the outer bound so ant-quic always sees it finish; shutdown
    /// aborts and joins them so no flight outlives the endpoint.
    one_sided_probe_flights: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,
    /// How many one-sided re-dials this node has started.
    #[cfg(test)]
    one_sided_redials: Arc<std::sync::atomic::AtomicU32>,
    /// How many one-sided warnings this node has logged.
    #[cfg(test)]
    one_sided_warnings: Arc<std::sync::atomic::AtomicU32>,
    /// How many both-stale liveness probes this node has started (#1419).
    #[cfg(test)]
    one_sided_probes: Arc<std::sync::atomic::AtomicU32>,
    /// Test-only pause after the repair disconnect and before its dial.
    /// Models a slow re-dial so the proactive scheduler can be observed
    /// inside the window (#1419).
    #[cfg(test)]
    one_sided_redial_pause: Arc<Mutex<Duration>>,
    /// Test-only pause before a both-stale liveness probe. Models a probe
    /// that cannot finish inside the outer bound (#1419).
    #[cfg(test)]
    one_sided_probe_pause: Arc<Mutex<Duration>>,
    /// Reconnect-suppression tombstones, keyed by peer id. Set when a peer is
    /// disconnected for a non-transport reason (policy rejection, pool
    /// eviction, admin, revocation, shutdown) so neither the proactive
    /// reconnect scheduler, nor the ant-quic lifecycle `Closed` watcher, nor
    /// the inbound accept loop (re)admits it — undoing a security rejection,
    /// churning an LRU eviction, or ignoring an operator teardown. See
    /// [`DisconnectReason`] and [`NetworkNode::is_reconnect_suppressed`].
    reconnect_suppressions: Arc<Mutex<HashMap<[u8; 32], ReconnectSuppression>>>,
    last_disconnect_reasons: Arc<Mutex<HashMap<[u8; 32], DisconnectReason>>>,
    /// Short-lived markers for connections closed intentionally by the
    /// background feeler probe so disconnect watchers (`Closed` and raw
    /// `P2pEvent::PeerDisconnected`) skip proactive `schedule_reconnect`
    /// without writing a suppression tombstone that would block demand dials,
    /// inbound connections, or gossip. Cleared on reconnect or expiry.
    feeler_probe_closes: Arc<Mutex<HashMap<[u8; 32], Instant>>>,
    /// Bootstrap seed links this node closed because it no longer needs them
    /// (#2892). A marker, not a #292 tombstone: it only stops this node's own
    /// background redials. Inbound sessions, demand dials and seed fallback
    /// dials ignore it. Holds the addresses blocked in ant-quic for the seed.
    shed_seed_links: Arc<Mutex<HashMap<[u8; 32], Vec<SocketAddr>>>>,
    /// What the last seed-shedding check saw (#2892), for `/network/status`.
    seed_links: Arc<Mutex<Option<crate::seed_links::SeedLinksSnapshot>>>,
    /// #1112: live seed-pin rejections, scoped to the address that
    /// mismatched (never the whole identity) and expiring after
    /// [`SEED_PIN_REJECTION_TTL`] — a bounded backoff, not a
    /// process-lifetime tombstone. The guards (`peer_admission`, the recv
    /// pump, the guarded-send policy) refuse only the mismatching
    /// connection/session, so a valid connection of the same identity at
    /// another address stays admitted whatever the dial completion order.
    /// A leaf mutex: never held across an await or another lock.
    seed_pin_rejections:
        std::sync::Arc<std::sync::Mutex<std::collections::HashMap<SocketAddr, SeedPinRejection>>>,
    /// #1112 (round 11): the address each recently observed connection
    /// GENERATION of a peer lived on — the source-session evidence the
    /// frame guard needs when a frame was queued and its connection
    /// closed before dispatch. Capped per peer (generations are never
    /// reused); a leaf mutex never held across an await or another lock.
    session_addr_ledger: Arc<Mutex<SessionAddrLedger>>,
    /// Test-only per-node override of the rejection TTL, so the expiry
    /// path is testable without real-time waits (`#[cfg(test)]`).
    #[cfg(test)]
    test_seed_pin_rejection_ttl: Arc<Mutex<Option<Duration>>>,
    /// Per-node, per-peer interlock for the real suppressed-inbound close.
    #[cfg(test)]
    suppressed_inbound_probe: Arc<Mutex<Option<SuppressedInboundProbe>>>,
    /// Gossip-plane bookkeeping per connected peer (issue #206). Populated
    /// only when `config.network_id` is `Some`: peers start
    /// [`PlanePeerState::Pending`] and are promoted to
    /// [`PlanePeerState::Cleared`] by a matching plane hello, or to
    /// [`PlanePeerState::LegacyCleared`] when one connection generation
    /// serves the whole legacy grace (#1403). Mismatched peers are
    /// tombstoned + disconnected and removed here.
    plane_peers: Arc<Mutex<HashMap<AntPeerId, PlanePeerState>>>,
    /// Last successful plane verification per peer (issue #206). Unlike
    /// [`Self::plane_peers`] this survives disconnects and connection
    /// replacement: within [`PLANE_REVERIFY_TTL`] a reconnecting peer is
    /// re-admitted as [`PlanePeerState::Cleared`] instead of re-gated, so
    /// connection churn cannot black-hole its gossip frames. Purged on a
    /// mismatched hello.
    plane_cleared_at: Arc<Mutex<HashMap<AntPeerId, Instant>>>,
    /// Per-peer cooldown for reply plane hellos sent when a matching hello
    /// arrives for a peer already in [`PlanePeerState::Cleared`] (issue #2528).
    plane_hello_replied_at: Arc<Mutex<HashMap<AntPeerId, Instant>>>,
    /// The plane gate's own receiver on the ant-quic peer-lifecycle stream
    /// (#1403 R2). `Some` only when `config.network_id` is `Some`. Each gate
    /// read applies the queued events first ([`drain_plane_lifecycle`]), so
    /// a winner change cannot wait for the gatekeeper task.
    plane_lifecycle: Arc<Mutex<Option<PlaneLifecycleReceiver>>>,
    /// Latest proactive MASQUE relay public address announced by ant-quic via
    /// `P2pEvent::RelayEstablished`, normalized for discovery announcements.
    relay_public_addr: Arc<Mutex<Option<SocketAddr>>>,
    /// Notified whenever [`Self::relay_public_addr`] changes to a new address
    /// so discovery heartbeats advertise it immediately.
    relay_public_addr_notify: Arc<tokio::sync::Notify>,
    /// Handles to the background tasks spawned at construction (receiver, accept
    /// loop, connection-pool eviction).
    ///
    /// Tracked so `shutdown` can abort and join them, releasing their endpoint
    /// clones before consuming the node. Network awaits never retain a guard
    /// on the shared node slot. Typed ant-quic shutdown then verifies release
    /// of the bound UDP socket before reporting success.
    background_tasks: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,
    /// One-shot shutdown coordinator shared by every clone. The ant node is
    /// consumed by shutdown, so both success and failure must remain visible
    /// after the first caller takes it; concurrent callers wait on this same
    /// terminal result instead of treating an empty `node` slot as success.
    shutdown_state: Arc<NetworkShutdownCoordinator>,
    /// Per-instance typed-shutdown failure injected after real cleanup.
    #[cfg(test)]
    shutdown_failure_for_test: Arc<Mutex<Option<String>>>,
    /// Test-only: capture PubSub `send_to_peer` payloads (recording transport).
    #[cfg(test)]
    pubsub_send_capture: Arc<Mutex<Vec<bytes::Bytes>>>,
    /// W3-H (#1164): the simulated link this node runs on, if any, so the
    /// pub-sub publish funnel can record attempts before mesh fan-out.
    #[cfg(test)]
    sim_link: Option<Arc<sim::SimLink>>,
    /// #1277 test-only seam: a one-shot pause in the teardown worker right
    /// after it clears the session registry (see
    /// [`NetworkNode::pause_shutdown_after_registry_clear_for_test`]).
    #[cfg(test)]
    registry_clear_pause_for_test: Arc<Mutex<Option<RegistryClearPause>>>,
    in_flight_peer_dials: Arc<Mutex<InFlightPeerDialTable>>,
    /// Durable backoff for background redials of unreachable peers (#2595).
    dead_peer_backoff: Arc<DeadPeerBackoff>,
    connected_dial_guard: Arc<ConnectedDialGuard>,
    linked_peers: Arc<LinkedPeers>,
    #[cfg(test)]
    peer_dial_pause_for_test: Arc<Mutex<HashMap<AntPeerId, PeerDialPause>>>,
    #[cfg(test)]
    peer_dial_executions_for_test: Arc<std::sync::atomic::AtomicUsize>,
}

#[derive(Debug, Clone)]
enum CoalescedDialError {
    ConnectionFailed(String),
    NodeError(String),
    NodeCreation(String),
}

impl CoalescedDialError {
    fn from_network_error(err: NetworkError) -> Self {
        match err {
            NetworkError::ConnectionFailed(msg) => Self::ConnectionFailed(msg),
            NetworkError::NodeError(msg) => Self::NodeError(msg),
            NetworkError::NodeCreation(msg) => Self::NodeCreation(msg),
            other => Self::ConnectionFailed(other.to_string()),
        }
    }

    fn into_network_error(self) -> NetworkError {
        match self {
            Self::ConnectionFailed(msg) => NetworkError::ConnectionFailed(msg),
            Self::NodeError(msg) => NetworkError::NodeError(msg),
            Self::NodeCreation(msg) => NetworkError::NodeCreation(msg),
        }
    }
}

type CoalescedDialOutput =
    Result<(SocketAddr, AntPeerId, ant_quic::TraversalMethod), CoalescedDialError>;

#[derive(Debug)]
struct InFlightPeerDial {
    direct_only: bool,
    addrs: Vec<SocketAddr>,
    result_rx: tokio::sync::watch::Receiver<Option<CoalescedDialOutput>>,
    cancel: tokio_util::sync::CancellationToken,
    waiters: std::sync::atomic::AtomicUsize,
    /// Longest time one caller waited before it left.
    longest_wait_ms: AtomicU64,
}

#[derive(Debug, Default)]
struct InFlightPeerDialTable {
    shutting_down: bool,
    next_id: u64,
    active: HashMap<AntPeerId, Arc<InFlightPeerDial>>,
    tasks: HashMap<u64, tokio::task::JoinHandle<()>>,
}

/// An abandoned dial is a failed dial once one caller has waited this long.
/// Sends and per-address redials give up after 3 to 5 s, which a live peer
/// behind a NAT can exceed, so those must not count. The reconnect ladder's
/// 10 s dials must, or a blackholed peer never backs off.
const ABANDONED_DIAL_COUNTS_AFTER: Duration = Duration::from_secs(6);

/// Whether a link of this kind answers a dial. A relayed link never answers a
/// direct-only one, whose caller wants a path without the relay.
fn link_satisfies(direct_only: bool, method: ant_quic::TraversalMethod) -> bool {
    !direct_only || method != ant_quic::TraversalMethod::Relay
}

enum ExistingConnection {
    Udp(SocketAddr, ant_quic::TraversalMethod),
    NonUdp,
}

fn dead_peer_refusal(peer_id: &AntPeerId, hold: Duration, caller: DialCaller) -> NetworkError {
    debug!(
        target: "x0x::connect",
        %caller,
        peer_id_prefix = %hex_prefix(&peer_id.0, 4),
        hold_secs = hold.as_secs(),
        "background redial skipped: peer is in dead-peer backoff"
    );
    NetworkError::ConnectionFailed(format!(
        "peer {} is in dead-peer backoff for {} s ({})",
        hex_prefix(&peer_id.0, 4),
        hold.as_secs(),
        caller.origin
    ))
}

struct PeerDialWaiterGuard {
    table: Arc<Mutex<InFlightPeerDialTable>>,
    peer_id: AntPeerId,
    flight: Arc<InFlightPeerDial>,
    joined: tokio::time::Instant,
}

impl Drop for PeerDialWaiterGuard {
    fn drop(&mut self) {
        let waited_ms = u64::try_from(self.joined.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.flight
            .longest_wait_ms
            .fetch_max(waited_ms, Ordering::AcqRel);
        let mut table = self
            .table
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let remaining = self.flight.waiters.fetch_sub(1, Ordering::AcqRel) - 1;
        if remaining == 0 {
            self.flight.cancel.cancel();
            if table
                .active
                .get(&self.peer_id)
                .is_some_and(|cur| Arc::ptr_eq(cur, &self.flight))
            {
                table.active.remove(&self.peer_id);
            }
        }
    }
}

#[cfg(test)]
type PeerDialPause = (
    tokio::sync::oneshot::Sender<()>,
    tokio::sync::oneshot::Receiver<()>,
);

/// #1277 test seam: the worker reports on the sender that it cleared the
/// session registry, then waits on the receiver before it shuts the
/// transport down.
#[cfg(test)]
type RegistryClearPause = (
    tokio::sync::oneshot::Sender<()>,
    tokio::sync::oneshot::Receiver<()>,
);

/// The test owns the release sender: a panic drops it and unblocks the
/// accept loop. Only the first close for the named peer consumes the pause.
#[cfg(test)]
#[derive(Debug)]
pub(crate) struct SuppressedInboundClosePause {
    pub reached: tokio::sync::oneshot::Sender<()>,
    pub resume: tokio::sync::oneshot::Receiver<()>,
    pub closed: tokio::sync::oneshot::Sender<bool>,
}

/// Observe the actual suppression branch and an exact frame dropped by
/// the receiver. This never injects a connection, event, or receive result.
#[cfg(test)]
#[derive(Debug)]
pub(crate) struct SuppressedInboundProbe {
    pub peer: AntPeerId,
    pub close: Option<SuppressedInboundClosePause>,
    pub frame: Bytes,
    pub dropped: Option<tokio::sync::oneshot::Sender<()>>,
}

#[derive(Clone, Debug)]
enum NetworkShutdownOutcome {
    Pending,
    Complete(Result<(), Arc<str>>),
}

#[derive(Debug)]
struct NetworkShutdownCoordinator {
    started: std::sync::atomic::AtomicBool,
    /// Cancelled when teardown starts, before the node is taken. Outbound
    /// dials select on it (see [`NetworkNode::dial_until_teardown`]), so no
    /// handshake outlives the start of teardown (#1262).
    teardown: tokio_util::sync::CancellationToken,
    outcome: tokio::sync::watch::Sender<NetworkShutdownOutcome>,
}

impl NetworkShutdownCoordinator {
    fn new() -> Self {
        let (outcome, _receiver) = tokio::sync::watch::channel(NetworkShutdownOutcome::Pending);
        Self {
            started: std::sync::atomic::AtomicBool::new(false),
            teardown: tokio_util::sync::CancellationToken::new(),
            outcome,
        }
    }

    async fn run<F>(&self, shutdown: F) -> NetworkResult<()>
    where
        F: std::future::Future<Output = Result<(), String>> + Send + 'static,
    {
        let mut outcome = self.outcome.subscribe();
        if self
            .started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            // Abandon every in-flight dial before the teardown worker runs.
            self.teardown.cancel();
            let completion = self.outcome.clone();
            tokio::spawn(async move {
                // Keep custody independent of the initiating caller: dropping
                // or cancelling that caller must not lose the consumed node or
                // let a later caller manufacture success from an empty slot.
                let worker = tokio::spawn(shutdown);
                let result = match worker.await {
                    Ok(result) => result.map_err(Arc::<str>::from),
                    Err(error) => Err(Arc::<str>::from(format!(
                        "network shutdown task failed: {error}"
                    ))),
                };
                completion.send_replace(NetworkShutdownOutcome::Complete(result));
            });
        }

        loop {
            match outcome.borrow_and_update().clone() {
                NetworkShutdownOutcome::Pending => {}
                NetworkShutdownOutcome::Complete(Ok(())) => return Ok(()),
                NetworkShutdownOutcome::Complete(Err(error)) => {
                    return Err(NetworkError::NodeError(format!(
                        "network shutdown failed: {error}"
                    )));
                }
            }
            // The coordinator retains the sender for its whole lifetime, so
            // closure is not expected. Still fail closed if that invariant is
            // ever broken rather than spinning or reporting release success.
            if outcome.changed().await.is_err() {
                return Err(NetworkError::NodeError(
                    "network shutdown completion channel closed".to_string(),
                ));
            }
        }
    }
}

/// The error a dial reports when network teardown abandons it (see
/// [`NetworkNode::dial_until_teardown`]).
fn dial_abandoned(origin: &'static str) -> NetworkError {
    tracing::debug!(
        target: "x0x::connect",
        origin,
        "dial abandoned: network teardown started"
    );
    NetworkError::ConnectionFailed("dial abandoned: network is shutting down".to_string())
}

/// #677 test-only seam: when armed for a node id, THAT node's accept loop
/// runs its real `None` branch on its next iteration instead of calling
/// `accept()`. Organically producing the `None`-without-shutdown case
/// requires a re-keyed inbound registration to land on the Rejected path —
/// a simultaneous-open tiebreaker loser — which is probabilistic, so tests
/// arm this one-shot probe and assert the loop still admits the NEXT
/// inbound connection. Targeted by node id because a test process runs one
/// accept loop per agent: a global flag would be consumed by whichever
/// loop iterates first (e.g. a mutual-dial reverse leg waking the dialer's
/// loop), leaving the node under test untouched.
#[cfg(test)]
pub(crate) static ACCEPT_NONE_PROBE: std::sync::Mutex<Option<[u8; 32]>> =
    std::sync::Mutex::new(None);

/// Clears the in-flight flag when the repair task ends, including cancel.
struct OneSidedRepairInflightGuard(Arc<AtomicBool>);

impl Drop for OneSidedRepairInflightGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl NetworkNode {
    /// Create a new network node with the given configuration.
    ///
    /// # Arguments
    ///
    /// * `config` - Network configuration options.
    /// * `bootstrap_cache_config` - Optional bootstrap peer cache configuration.
    ///   The cache instance itself is owned by the ant-quic endpoint (one cache
    ///   per node, shared by transport reconnection and x0x enrichment); this
    ///   parameter only chooses where it lives and whether it persists. When
    ///   `None`, ant-quic's default applies — a **host-shared** cache directory,
    ///   so callers running multiple nodes per host should pass an explicit
    ///   per-instance config.
    /// * `keypair` - Optional ML-DSA-65 keypair for identity unification. When provided,
    ///   the ant-quic `Node` uses this keypair for QUIC TLS, making the transport PeerId
    ///   equal to the x0x MachineId derived from the same key.
    ///
    /// # Returns
    ///
    /// A new NetworkNode on success.
    ///
    /// # Errors
    ///
    /// Returns `NetworkError` if node creation fails.
    pub async fn new(
        config: NetworkConfig,
        bootstrap_cache_config: Option<ant_quic::BootstrapCacheConfig>,
        keypair: Option<(ant_quic::MlDsaPublicKey, ant_quic::MlDsaSecretKey)>,
    ) -> NetworkResult<Self> {
        // Resolve the key before constructing ant-quic: its `None` path uses
        // this same ML-DSA generator, but would keep the secret inside the
        // endpoint and leave PubSub unable to sign as the transport peer.
        let (public_key, secret_key) = match keypair {
            Some(pair) => pair,
            None => ant_quic::generate_ml_dsa_keypair().map_err(|e| {
                NetworkError::NodeCreation(format!("failed to generate transport keypair: {e}"))
            })?,
        };
        let expected_peer_id = ant_quic::derive_peer_id_from_public_key(&public_key);
        let transport_signing_key = TransportSigningKey(Arc::new(bound_transport_signing_key(
            expected_peer_id,
            &public_key,
            &secret_key,
        )?));
        let mut builder = NodeConfig::builder()
            // Mitigation, not a correctness fix: give ant-quic's bounded
            // app-facing recv queue enough headroom to match x0x's forwarding
            // queues during explicit raw receive-ACK stress. This trades memory
            // for fewer ACK-starvation false negatives; the forwarding channel
            // pressure warnings below are the operator signal that the system is
            // leaning on this buffer and needs load shedding or a structural
            // recv-pump fix.
            //
            // X0X-0063 bumped this from 10_000 → 50_000 after the 4 h
            // confirmatory soak on x0x 0.19.35 (sg 0.5.40, ant-quic 0.27.15)
            // recorded **1,025,150 high_water_count events on nyc** —
            // saturation occurring continuously at ~67/s. The 10_000 ceiling
            // was insufficient once X0X-0061 bumped the saorsa-gossip
            // PER_PEER_REPUBLISH_TIMEOUT 750 ms → 2500 ms, because each
            // outbound send task now holds a data_tx slot for up to 2.5 s
            // (3.3× the prior hold time). 50_000 gives proportional headroom.
            // This remains a mitigation — under truly sustained overload
            // backpressure earlier in the pubsub flush_ihave_batches loop is
            // the proper fix.
            .data_channel_capacity(50_000)
            // Deliberately NOT 50_000 like data_channel_capacity above: this
            // is the per-connection QUIC uni-stream credit we ADVERTISE to
            // the remote, and ant-quic materializes a streams-table slot for
            // every advertised stream at Connection construction — 50_000
            // slots ≈ 1.6 MB per connection (live OR failed dial), the
            // dominant term in the v0.31 memory investigation (ant-quic#210:
            // ~2.3 MB retained per failed dial to an unreachable peer).
            // The X0X-0063 soak that justified 50_000 measured data_tx slot
            // saturation (~67 events/s × ≤2.5 s hold ≈ hundreds concurrent),
            // which bounds *our outbound* sends against the PEER's limit —
            // not what we must advertise inbound. #378 fix B: the advertised
            // stream budget is the receiver's ingest-backpressure valve
            // (quinn#1061) — 4_096 let a sender pile thousands of unread
            // streams into the assembler behind a blocked reader
            // (recv_streams_with_unread 3,546 measured = one saturated
            // budget). 256 still gives ~4× headroom over the X0X-0063
            // observed concurrency (~hundreds in flight) while capping the
            // unread pileup and its flow-control dead weight at ~1/16th.
            .max_concurrent_uni_streams(256);

        if let Some(bind_addr) = config.bind_addr {
            builder = builder.bind_addr(bind_addr);
        }

        let isolated = test_isolation_active();
        for peer_addr in config.known_peers(isolated) {
            builder = builder.known_peer(peer_addr);
        }

        // The exact pair retained for PubSub must also identify the QUIC node.
        builder = builder.keypair(public_key, secret_key);

        // X0X-0062 reviewer P2 #2: surface ant-quic's best-effort UPnP
        // port-mapping toggle so operators on networks without IGD support
        // (or with policy against it) can disable it via `NetworkConfig`
        // (and downstream via the daemon's config TOML / CLI flag).
        builder = builder.port_mapping_enabled(config.port_mapping_enabled && !isolated);

        // #417/#462: mirror ant-quic's mDNS toggle so embedders and tests
        // can keep co-located nodes from discovering each other via the
        // shared mDNS service and auto-connecting beneath x0x's policy
        // gates.
        builder = builder.mdns_enabled(config.mdns_allowed(isolated));
        builder = builder.relay_service_enabled(config.relay_service_enabled);
        builder = builder.relay_forward_mode(config.relay_forward_mode);
        builder = builder.auto_migrate(config.auto_migrate);
        builder = builder.standby_relay_failover(config.standby_relay_failover);
        builder = builder.nat64_synthesis(config.nat64_synthesis);
        builder = builder.keep_alive_policy(config.keep_alive_policy);

        // Single-cache architecture: the endpoint owns the bootstrap cache;
        // x0x borrows the same instance below instead of opening a second
        // cache on the same directory. The sim backend (test builds) keeps
        // its own copy of the config — see the sim claim below.
        #[cfg(test)]
        let sim_cache_config = bootstrap_cache_config.clone();
        let dead_peer_backoff = DeadPeerBackoff::open(
            bootstrap_cache_config
                .as_ref()
                .filter(|cache| cache.persist)
                .map(|cache| cache.cache_dir.join(DEAD_PEER_BACKOFF_FILE)),
            crate::dm::now_unix_ms(),
        )
        .await;
        if let Some(cache_config) = bootstrap_cache_config {
            builder = builder.bootstrap_cache(cache_config);
        }

        // Issue #206: validate the gossip-plane id up front so a malformed
        // value fails node construction loudly instead of silently disabling
        // isolation.
        if let Some(id) = &config.network_id {
            validate_plane_id(id).map_err(NetworkError::NodeCreation)?;
            // Isolate LAN discovery by plane as well. Without a namespace,
            // co-located daemons on different planes still find each other via
            // the shared `ant-quic` mDNS service and auto-connect, so the plane
            // gate only ever rejects them after the connection exists.
            builder = builder.mdns_namespace(id.clone());
        }

        // W3-H (#1164): a test-build node whose plane has a registered
        // simulation fabric runs on it instead of binding a QUIC socket.
        // #1112 (round 22): the sim backend honors the cache config too
        // (in-memory while `persist` is off), so cached-dial paths are
        // exercisable end to end on the fabric. The endpoint-owned cache
        // maintenance loop is absent on this backend; tests do not rely
        // on it.
        #[cfg(test)]
        if let Some(link) = sim::claim(&config, expected_peer_id) {
            let cache = match sim_cache_config {
                Some(cfg) => Some(Arc::new(
                    ant_quic::BootstrapCache::open(cfg).await.map_err(|e| {
                        NetworkError::NodeCreation(format!("bootstrap cache open failed: {e}"))
                    })?,
                )),
                None => None,
            };
            return Ok(Self::assemble(
                config,
                LinkNode::Sim(link),
                expected_peer_id,
                transport_signing_key,
                cache,
                dead_peer_backoff,
            )
            .await);
        }

        let node = Node::with_config(builder.build()).await.map_err(|e| {
            NetworkError::NodeCreation(format!("Failed to create ant-quic node: {}", e))
        })?;

        let peer_id = node.peer_id();
        if transport_signing_key.0.peer_id().to_bytes() != peer_id.0 {
            node.shutdown().await;
            return Err(NetworkError::NodeCreation(
                "ant-quic peer ID does not match pub-sub signer".to_string(),
            ));
        }
        // Share the endpoint's cache instance (never a second handle on the
        // same file). The endpoint runs cache maintenance itself.
        let bootstrap_cache = Some(node.bootstrap_cache());
        Ok(Self::assemble(
            config,
            LinkNode::Quic(node),
            peer_id,
            transport_signing_key,
            bootstrap_cache,
            dead_peer_backoff,
        )
        .await)
    }

    /// Everything in [`Self::new`] after the transport backend exists:
    /// channels, pools, the receive pump and the other background tasks.
    /// Split out (behaviour unchanged) so the W3-H simulation backend
    /// (#1164) is assembled by exactly the production code.
    async fn assemble(
        config: NetworkConfig,
        node: LinkNode,
        peer_id: AntPeerId,
        transport_signing_key: TransportSigningKey,
        bootstrap_cache: Option<Arc<ant_quic::BootstrapCache>>,
        dead_peer_backoff: DeadPeerBackoff,
    ) -> Self {
        #[cfg(test)]
        let sim_link = match &node {
            LinkNode::Sim(link) => Some(Arc::clone(link)),
            LinkNode::Quic(_) => None,
        };
        let (event_sender, _event_receiver) = broadcast::channel(32);
        // Inbound gossip buffers are split by stream type so PubSub back-pressure
        // cannot block Bulk presence beacons or Membership/SWIM control traffic.
        // PubSub keeps the historical 10k capacity to match subscription buffers;
        // lower-volume control streams use smaller dedicated queues.
        let (recv_pubsub_tx, recv_pubsub_rx) = mpsc::channel(GOSSIP_PUBSUB_RECV_CAPACITY);
        let (recv_membership_tx, recv_membership_rx) = mpsc::channel(GOSSIP_CONTROL_RECV_CAPACITY);
        let (recv_bulk_tx, recv_bulk_rx) = mpsc::channel(GOSSIP_CONTROL_RECV_CAPACITY);
        let (direct_tx, direct_rx) = mpsc::channel(10_000);
        // X0X-0070b: dedicated low-rate channel for inbound RelayedDm
        // envelopes. Engages only on the relay-fallback path; steady-state
        // volume is bounded by the failure-trigger threshold + freshness
        // window per peer, so 256 is generous.
        let (relayed_dm_tx, relayed_dm_rx) = mpsc::channel(256);
        let (revocation_sync_tx, revocation_sync_rx) = mpsc::channel(256);
        let plane_admitted_notify = Arc::new(tokio::sync::Notify::new());
        let recv_pump_diagnostics = Arc::new(RecvPumpDiagnostics::new());
        let pool_max_connections = effective_max_connections_for(config.max_connections);
        let connection_pool = Arc::new(ConnectionPool::new(
            pool_max_connections,
            CONNECTION_POOL_IDLE_EVICT_AFTER,
            CONNECTION_POOL_EVICTION_INTERVAL,
        ));
        let shutdown_state = Arc::new(NetworkShutdownCoordinator::new());
        // The registry shares the teardown token so it refuses inserts once
        // teardown has started (#1277).
        let authenticated_sessions = Arc::new(Mutex::new(AuthenticatedSessions::new(
            shutdown_state.teardown.clone(),
        )));
        // #1403 R2: subscribe before the node is shared, so the plane gate
        // sees every lifecycle event from the start.
        let plane_lifecycle = Arc::new(Mutex::new(
            config
                .network_id
                .as_ref()
                .map(|_| node.subscribe_all_peer_events()),
        ));
        let raw_events = node.quic().map(ant_quic::Node::subscribe_raw);
        let relay_public_addr = Arc::new(Mutex::new(None));
        let relay_public_addr_notify = Arc::new(tokio::sync::Notify::new());

        let upload_cap = UploadCap::new(config.max_upload_mbps);
        let network_node = Self {
            node: Arc::new(RwLock::new(Some(node))),
            config,
            event_sender,
            recv_pubsub_tx,
            recv_pubsub_rx: Arc::new(tokio::sync::Mutex::new(recv_pubsub_rx)),
            recv_membership_tx,
            recv_membership_rx: Arc::new(tokio::sync::Mutex::new(recv_membership_rx)),
            recv_bulk_tx,
            recv_bulk_rx: Arc::new(tokio::sync::Mutex::new(recv_bulk_rx)),
            recv_pump_diagnostics,
            pubsub_topic_priority: Arc::new(OnceLock::new()),
            #[cfg(test)]
            receiver_captured_priority: Arc::new(OnceLock::new()),
            churn: Arc::new(ChurnCounters::default()),
            bandwidth: Arc::new(BandwidthCounters::new()),
            upload_cap,
            direct_tx,
            direct_rx: Arc::new(tokio::sync::Mutex::new(direct_rx)),
            relayed_dm_tx,
            relayed_dm_rx: Arc::new(tokio::sync::Mutex::new(relayed_dm_rx)),
            revocation_sync_tx,
            revocation_sync_rx: Arc::new(tokio::sync::Mutex::new(revocation_sync_rx)),
            plane_admitted_notify,
            peer_id,
            transport_signing_key,
            bootstrap_cache,
            connection_pool,
            authenticated_sessions,
            liveness_locks: Arc::new(Mutex::new(HashMap::new())),
            liveness_last_ready: Arc::new(Mutex::new(HashMap::new())),
            liveness_repair_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_LIVENESS_REPAIRS)),
            one_sided_repairs: Arc::new(Mutex::new(HashMap::new())),
            one_sided_dial_gate: Arc::new(Mutex::new(HashMap::new())),
            one_sided_repair_inflight: Arc::new(AtomicBool::new(false)),
            one_sided_repair_task: Arc::new(Mutex::new(None)),
            one_sided_probe_flights: Arc::new(Mutex::new(Vec::new())),
            #[cfg(test)]
            one_sided_redials: Arc::new(std::sync::atomic::AtomicU32::new(0)),
            #[cfg(test)]
            one_sided_warnings: Arc::new(std::sync::atomic::AtomicU32::new(0)),
            #[cfg(test)]
            one_sided_probes: Arc::new(std::sync::atomic::AtomicU32::new(0)),
            #[cfg(test)]
            one_sided_redial_pause: Arc::new(Mutex::new(Duration::ZERO)),
            #[cfg(test)]
            one_sided_probe_pause: Arc::new(Mutex::new(Duration::ZERO)),
            reconnect_suppressions: Arc::new(Mutex::new(HashMap::new())),
            last_disconnect_reasons: Arc::new(Mutex::new(HashMap::new())),
            feeler_probe_closes: Arc::new(Mutex::new(HashMap::new())),
            shed_seed_links: Arc::new(Mutex::new(HashMap::new())),
            seed_links: Arc::new(Mutex::new(None)),
            seed_pin_rejections: std::sync::Arc::new(std::sync::Mutex::new(
                std::collections::HashMap::new(),
            )),
            session_addr_ledger: Arc::new(Mutex::new(HashMap::new())),
            #[cfg(test)]
            test_seed_pin_rejection_ttl: Arc::new(Mutex::new(None)),
            #[cfg(test)]
            suppressed_inbound_probe: Arc::new(Mutex::new(None)),
            plane_peers: Arc::new(Mutex::new(HashMap::new())),
            plane_cleared_at: Arc::new(Mutex::new(HashMap::new())),
            plane_hello_replied_at: Arc::new(Mutex::new(HashMap::new())),
            plane_lifecycle,
            relay_public_addr,
            relay_public_addr_notify,
            background_tasks: Arc::new(Mutex::new(Vec::new())),
            shutdown_state,
            #[cfg(test)]
            shutdown_failure_for_test: Arc::new(Mutex::new(None)),
            #[cfg(test)]
            pubsub_send_capture: Arc::new(Mutex::new(Vec::new())),
            #[cfg(test)]
            sim_link,
            #[cfg(test)]
            registry_clear_pause_for_test: Arc::new(Mutex::new(None)),
            in_flight_peer_dials: Arc::new(Mutex::new(InFlightPeerDialTable::default())),
            dead_peer_backoff: Arc::new(dead_peer_backoff),
            connected_dial_guard: Arc::new(ConnectedDialGuard::default()),
            linked_peers: Arc::new(LinkedPeers::default()),
            #[cfg(test)]
            peer_dial_pause_for_test: Arc::new(Mutex::new(HashMap::new())),
            #[cfg(test)]
            peer_dial_executions_for_test: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        };

        let receiver = network_node.spawn_receiver();
        let accept = network_node.spawn_accept_loop();
        let eviction = network_node.spawn_connection_pool_eviction();
        let plane_gatekeeper = network_node.spawn_plane_gatekeeper();
        let ledger_watcher = network_node.spawn_session_ledger_watcher();
        let mut spawned_tasks = vec![receiver, accept, eviction, plane_gatekeeper, ledger_watcher];
        if let Some(raw_events) = raw_events {
            spawned_tasks.push(network_node.spawn_relay_addr_watcher(raw_events));
        }
        // Record the handles so `shutdown` can abort and join their endpoint
        // operations before consuming the node. This runs
        // at construction before the node is shared, so there is no contention;
        // if the lock is somehow poisoned, recover the guard rather than panic
        // (the handles are only used for clean teardown).
        match network_node.background_tasks.lock() {
            Ok(mut tasks) => tasks.extend(spawned_tasks),
            Err(poisoned) => poisoned.into_inner().extend(spawned_tasks),
        }

        // #368 gate 2: pure-observation churn counters over ant-quic's
        // event streams (connect direction, redials-of-connected,
        // generation replace/close lifecycle). Zero behaviour change.
        if let Some(node) = network_node
            .node
            .read()
            .await
            .as_ref()
            .and_then(LinkNode::quic)
        {
            Arc::clone(&network_node.churn).spawn_observer(node);
        }

        network_node
    }

    /// W3-H (#1164): record a pub-sub publish attempt on the simulated
    /// fabric's trace before any mesh fan-out (no-op on QUIC).
    #[cfg(test)]
    pub(crate) fn sim_note_publish(&self, topic: &str, payload: &[u8]) {
        if let Some(link) = &self.sim_link {
            link.note_publish(topic, payload);
        }
    }

    /// Get the configuration for this node.
    ///
    /// # Returns
    ///
    /// A reference to the network configuration.
    pub fn config(&self) -> &NetworkConfig {
        &self.config
    }

    /// Test-only: drain captured PubSub outbound frames (recording transport).
    #[cfg(test)]
    pub fn take_pubsub_send_capture(&self) -> Vec<bytes::Bytes> {
        match self.pubsub_send_capture.lock() {
            Ok(mut guard) => std::mem::take(&mut *guard),
            Err(poisoned) => std::mem::take(&mut *poisoned.into_inner()),
        }
    }

    /// The bootstrap peer cache shared with the ant-quic endpoint.
    ///
    /// This is the endpoint's own cache instance (see
    /// [`ant_quic::Node::bootstrap_cache`]) — enrich and query it freely,
    /// but do not call `start_maintenance` on it: the endpoint already
    /// runs maintenance.
    pub fn bootstrap_cache(&self) -> Option<Arc<ant_quic::BootstrapCache>> {
        self.bootstrap_cache.clone()
    }

    /// #1964 request 5: transport bandwidth snapshot — per-kind byte totals
    /// for the process lifetime plus rolling up/down rates (see the
    /// [`bandwidth`] module docs for what is metered). Surfaced additively
    /// by `GET /status` and the CLI so users can see what the node costs
    /// them.
    #[must_use]
    pub fn bandwidth_usage(&self) -> bandwidth::BandwidthUsage {
        self.bandwidth.snapshot()
    }

    /// Shared outbound upload-cap governor.
    #[must_use]
    pub fn upload_cap(&self) -> &Arc<UploadCap> {
        &self.upload_cap
    }

    /// Snapshot of upload-cap status, per-class metrics, and sustained fault state.
    #[must_use]
    pub fn upload_cap_status(&self) -> upload_cap::UploadCapStatus {
        self.upload_cap.status()
    }

    /// Get the configured bind address (may contain port 0 before binding).
    ///
    /// # Returns
    ///
    /// The bind address from config. Note: if the config specifies port 0,
    /// this returns port 0. Use `bound_addr()` for the real OS-assigned port.
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.config.bind_addr
    }

    /// Get the actual bound address from the QUIC endpoint.
    ///
    /// Unlike `local_addr()` which returns the config value (possibly port 0),
    /// this queries the running endpoint for the real OS-assigned address.
    /// Falls back to the config bind address if the endpoint is unavailable.
    pub async fn bound_addr(&self) -> Option<SocketAddr> {
        if let Some(status) = self.node_status().await {
            Some(status.local_addr)
        } else {
            self.config.bind_addr
        }
    }

    /// Get the external address as observed by remote peers.
    ///
    /// Returns `None` until at least one connection has completed and the
    /// remote peer has reported our address via OBSERVED_ADDRESS frames.
    pub async fn external_addr(&self) -> Option<SocketAddr> {
        let node_guard = self.node.read().await;
        node_guard.as_ref().and_then(|n| n.external_addr())
    }

    /// Get the best routable address for advertising to other peers.
    ///
    /// Prefers the external (observed) address over the local bind address.
    /// Filters out unroutable addresses (unspecified IP or port 0).
    pub async fn routable_addr(&self) -> Option<SocketAddr> {
        // Prefer observed external address
        if let Some(addr) = self.external_addr().await {
            return Some(addr);
        }
        // Fall back to the real bound address (resolves OS-assigned ports),
        // then to the config bind address. Either way, reject unspecified
        // IPs and port 0 — those are not connectable.
        let addr = self.bound_addr().await?;
        if addr.ip().is_unspecified() || addr.port() == 0 {
            return None;
        }
        Some(addr)
    }

    /// Get the full node status from ant-quic, including NAT type,
    /// external addresses, connection stats, and relay/coordinator state.
    pub async fn node_status(&self) -> Option<ant_quic::NodeStatus> {
        let node = self.node.read().await.as_ref().cloned()?;
        Some(node.quic()?.status().await)
    }

    /// Return the canonical set of globally routable external IP addresses
    /// currently observed across live connections without rebuilding full
    /// [`ant_quic::NodeStatus`].
    pub async fn observed_external_ips(&self) -> std::collections::BTreeSet<std::net::IpAddr> {
        let Some(node) = self.node.read().await.as_ref().cloned() else {
            return std::collections::BTreeSet::new();
        };
        let Some(quic) = node.quic() else {
            return std::collections::BTreeSet::new();
        };
        quic.inner_endpoint()
            .all_external_addrs()
            .into_iter()
            .chain(quic.external_addr())
            .map(|addr| normalize_v4_mapped_addr(addr).ip())
            .filter(|ip| crate::is_globally_routable(*ip))
            .collect()
    }

    /// Enable or disable MASQUE relay serving at runtime without restarting the node.
    ///
    /// Returns `true` when applied to a live QUIC node, `false` if the transport is unavailable.
    pub async fn set_relay_service_enabled(&self, enabled: bool) -> bool {
        let Some(node) = self.node.read().await.as_ref().cloned() else {
            return false;
        };
        let Some(quic) = node.quic() else {
            return false;
        };
        quic.set_relay_service_enabled(enabled);
        true
    }

    /// Apply `quota` and enable or disable MASQUE relay serving at runtime.
    ///
    /// Returns `true` when applied to a live QUIC node, `false` if the transport is unavailable.
    pub async fn set_relay_service_enabled_with_quota(
        &self,
        enabled: bool,
        quota: CommunityRelayQuotaPolicy,
    ) -> bool {
        let Some(node) = self.node.read().await.as_ref().cloned() else {
            return false;
        };
        let Some(quic) = node.quic() else {
            return false;
        };
        quic.set_relay_service_enabled_with_quota(enabled, quota.to_ant_quic_quota());
        true
    }

    /// Return the currently active MASQUE relay service quota, if a relay server exists.
    pub async fn relay_service_quota(&self) -> Option<ant_quic::RelayServiceQuota> {
        let node = self.node.read().await.as_ref().cloned()?;
        node.quic()?.relay_service_quota()
    }

    /// Run an on-demand zero-STUN peer dial-back reachability probe.
    pub async fn probe_direct_reachability(&self) -> Option<ant_quic::DialBackReport> {
        let node = self.node.read().await.as_ref().cloned()?;
        Some(node.quic()?.probe_direct_reachability().await)
    }

    /// Snapshot ACK-v2 per-stage latency and outcome diagnostics.
    pub async fn ack_diagnostics(&self) -> Option<ant_quic::AckDiagnosticsSnapshot> {
        let node = self.node.read().await.as_ref().cloned()?;
        Some(node.quic()?.ack_diagnostics())
    }

    /// Snapshot `data_tx` channel saturation diagnostics (X0X-0039).
    ///
    /// Surfaces depth, capacity, and cumulative high-water-count for the
    /// shared `mpsc::Sender` fed by every per-connection reader task.
    /// Returns `None` when the network node is not yet initialised.
    pub async fn data_channel_diagnostics(
        &self,
    ) -> Option<ant_quic::DataChannelDiagnosticsSnapshot> {
        let node = self.node.read().await.as_ref().cloned()?;
        Some(node.quic()?.data_channel_diagnostics())
    }

    /// Snapshot GSO bundle send diagnostics (X0X-0043).
    ///
    /// Returns cumulative counts of multi-segment GSO bundles submitted to
    /// the kernel send path and of bundles reported as partial / failed.
    /// Returns `None` when the network node is not yet initialised.
    pub async fn gso_diagnostics(&self) -> Option<ant_quic::GsoDiagnosticsSnapshot> {
        let node = self.node.read().await.as_ref().cloned()?;
        Some(node.quic()?.gso_diagnostics())
    }

    /// Snapshot relay-to-direct migration and `AQPM` v1 coordinated punch diagnostics.
    ///
    /// Returns `None` when the network node is not yet initialised.
    pub async fn migration_diagnostics(&self) -> Option<MigrationDiagnosticsSnapshot> {
        let node = self.node.read().await.as_ref().cloned()?;
        let stats = node.quic()?.inner_endpoint().migration_stats();
        Some(MigrationDiagnosticsSnapshot {
            attempts: stats.attempts.load(Ordering::Relaxed),
            successful: stats.successful.load(Ordering::Relaxed),
            failed: stats.failed.load(Ordering::Relaxed),
            paths_probed: stats.paths_probed.load(Ordering::Relaxed),
            avg_migration_time_ms: stats.avg_migration_time_ms.load(Ordering::Relaxed),
            relay_punch_coordinated: stats.relay_punch_coordinated.load(Ordering::Relaxed),
            relay_punch_fallbacks: stats.relay_punch_fallbacks.load(Ordering::Relaxed),
        })
    }

    /// Active liveness probe for a peer (ant-quic 0.27.2 #173).
    ///
    /// Sends a lightweight probe envelope, waits for the remote reader's
    /// ACK-v1 reply, and returns measured RTT. Invisible to the recv pipeline.
    /// Returns `None` when the network node is not yet initialised.
    pub async fn probe_peer(
        &self,
        peer_id: AntPeerId,
        timeout: std::time::Duration,
    ) -> Option<Result<std::time::Duration, ant_quic::NodeError>> {
        let node = self.node.read().await.as_ref().cloned()?;
        Some(node.probe_peer(&peer_id, timeout).await)
    }

    /// Best-effort connection health snapshot for a peer (ant-quic 0.27.1 #170).
    pub async fn connection_health(
        &self,
        peer_id: AntPeerId,
    ) -> Option<ant_quic::ConnectionHealth> {
        let node = self.node.read().await.as_ref().cloned()?;
        Some(node.connection_health(&peer_id).await)
    }

    /// Connected peers and their send/receive ages (#1419).
    ///
    /// `GET /health` does not call this. The health refresher does, off
    /// the watchdog path (#600).
    pub(crate) async fn connected_link_ages(&self) -> Vec<LinkAgeSample> {
        let Some(node) = self.node.read().await.as_ref().cloned() else {
            return Vec::new();
        };
        let now = Instant::now();
        let connected = node.connected_peers().await;
        let mut rows = Vec::with_capacity(connected.len());
        for connection in connected {
            let health = node.connection_health(&connection.peer_id).await;
            if !health.connected {
                continue;
            }
            rows.push(LinkAgeSample {
                peer: connection.peer_id,
                age: LinkTrafficAge {
                    sent_ago: health
                        .last_sent_at
                        .map(|at| now.saturating_duration_since(at)),
                    received_ago: health
                        .last_received_at
                        .map(|at| now.saturating_duration_since(at)),
                },
            });
        }
        rows
    }

    /// The shared dial permit for `peer` (#1419).
    ///
    /// The repair and the proactive scheduler both dial only while holding
    /// this permit. `lock_owned` keeps the guard `Send` across the cache
    /// wait and the dials inside `tokio::spawn`.
    pub(crate) fn one_sided_dial_gate(&self, peer: AntPeerId) -> Arc<tokio::sync::Mutex<()>> {
        let mut gates = match self.one_sided_dial_gate.lock() {
            Ok(gates) => gates,
            Err(poisoned) => poisoned.into_inner(),
        };
        gates
            .entry(peer)
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    /// Drop `peer`'s dial permit when this caller is the last holder besides
    /// the map. A scheduler that still holds the same permit keeps the entry,
    /// so two permits are not created for one peer.
    fn drop_idle_one_sided_dial_gate(&self, peer: &AntPeerId, held: &Arc<tokio::sync::Mutex<()>>) {
        if Arc::strong_count(held) != 2 {
            return;
        }
        let mut gates = match self.one_sided_dial_gate.lock() {
            Ok(gates) => gates,
            Err(poisoned) => poisoned.into_inner(),
        };
        let idle = gates
            .get(peer)
            .is_some_and(|existing| Arc::ptr_eq(existing, held) && Arc::strong_count(held) == 2);
        if idle {
            gates.remove(peer);
        }
    }

    /// Drop idle permits for peers that are no longer connected.
    fn prune_gone_one_sided_dial_gates(&self, samples: &[LinkAgeSample]) {
        let mut gates = match self.one_sided_dial_gate.lock() {
            Ok(gates) => gates,
            Err(poisoned) => poisoned.into_inner(),
        };
        gates.retain(|peer, gate| {
            let connected = samples.iter().any(|sample| sample.peer == *peer);
            connected || Arc::strong_count(gate) > 1
        });
    }

    /// How many dial permits the map still holds.
    #[cfg(test)]
    pub(crate) fn one_sided_dial_gate_count(&self) -> usize {
        match self.one_sided_dial_gate.lock() {
            Ok(gates) => gates.len(),
            Err(poisoned) => poisoned.into_inner().len(),
        }
    }

    /// Arm the scheduler attempt that is about to wait on the discovery cache.
    ///
    /// [`Self::claim_one_sided_redial`] cancels the token. The scheduler
    /// must not call either dial after that, and it must drop the dial
    /// permit so the repair can take it.
    pub(crate) fn arm_one_sided_scheduler_attempt(
        &self,
        peer: &AntPeerId,
    ) -> tokio_util::sync::CancellationToken {
        let mut map = match self.one_sided_repairs.lock() {
            Ok(map) => map,
            Err(poisoned) => poisoned.into_inner(),
        };
        let entry = map.entry(*peer).or_default();
        let token = tokio_util::sync::CancellationToken::new();
        if let Some(previous) = entry.scheduler_cancel.replace(token.clone()) {
            previous.cancel();
        }
        token
    }

    /// Time left before the proactive reconnect scheduler may dial `peer_id`.
    ///
    /// The one-sided repair records its attempt before it disconnects. That
    /// disconnect is reconnect-eligible, so the scheduler also runs. It
    /// must wait out this backoff. The repair dial is the attempt inside
    /// the window.
    ///
    /// A peer in dead-peer backoff (#2595) also answers here, because every
    /// background redialer asks this before it dials. The answer is zero, not
    /// the real hold: the scheduler sleeps for this value while it keeps its
    /// reconnect slot, and the zero-peer re-bootstrap loop waits for all
    /// slots to clear. Zero means "skip this attempt". An isolated node gets
    /// no dead-peer hold ([`Self::background_redial_hold`]).
    pub(crate) fn one_sided_repair_backoff_remaining(&self, peer_id: [u8; 32]) -> Option<Duration> {
        self.one_sided_repair_hold(peer_id).or_else(|| {
            self.background_redial_hold(&peer_id)
                .map(|_| Duration::ZERO)
        })
    }

    fn one_sided_repair_hold(&self, peer_id: [u8; 32]) -> Option<Duration> {
        let map = match self.one_sided_repairs.lock() {
            Ok(map) => map,
            Err(poisoned) => poisoned.into_inner(),
        };
        let at = map.get(&ant_quic::PeerId(peer_id))?.last_attempt?;
        let left =
            ONE_SIDED_REDIAL_BACKOFF.saturating_sub(Instant::now().saturating_duration_since(at));
        if left.is_zero() {
            None
        } else {
            Some(left)
        }
    }

    /// The degraded peer set for the stored health view (#1419).
    ///
    /// Peers selected by the same-peer rule are degraded at once. A peer
    /// whose two directions are both stale while other sampled peers still
    /// have traffic is decided by a bounded liveness probe: a quiet link
    /// answers and stays up, a broken link fails the probe, joins the
    /// degraded set and is then re-dialled once by
    /// [`Self::repair_one_sided_links`]. Only a probe failure that names
    /// the link degrades the peer ([`one_sided_probe_confirms_broken`]).
    /// A busy endpoint or a probe-incapable peer is inconclusive, and an
    /// inconclusive probe extends no confirmation, so a peer is never
    /// degraded or re-dialled on inconclusive evidence alone. A peer stays
    /// in the degraded set while a confirming probe sits inside the window
    /// and its sample stays both-directions stale, even when other peers
    /// go quiet. A peer this node probed inside the probe-fresh window
    /// ([`ONE_SIDED_FLOWING`] plus [`ONE_SIDED_PROBE_OUTER_TIMEOUT`]), with
    /// no live broken-link verdict — successful or inconclusive — does not
    /// count as the flowing peer for
    /// another candidate, so probing cannot bootstrap probing on a quiet
    /// node. Each peer is probed at most once per
    /// [`ONE_SIDED_REDIAL_BACKOFF`], never-probed candidates go first,
    /// at most [`ONE_SIDED_PROBES_PER_TICK`] probes run per tick, and
    /// each probe is under an outer [`ONE_SIDED_PROBE_OUTER_TIMEOUT`]
    /// bound because ant-quic's own bound starts at the reply wait.
    pub(crate) async fn resolve_one_sided_peers(
        &self,
        samples: &[LinkAgeSample],
    ) -> Vec<AntPeerId> {
        let now = Instant::now();
        let mut degraded;
        let mut to_probe = Vec::new();
        let mut probe_ats: HashMap<AntPeerId, Instant> = HashMap::new();
        {
            let map = match self.one_sided_repairs.lock() {
                Ok(map) => map,
                Err(poisoned) => poisoned.into_inner(),
            };
            // A peer this node probed just now, with no live broken-link
            // verdict, is fresh only because of that probe. A successful
            // probe and an inconclusive one count the same. Such a peer
            // must not qualify another quiet peer for probing.
            // The window covers the reply too: ant-quic stamps the
            // receive activity when the ack arrives, up to one probe
            // budget after the tick began.
            let probe_fresh_window = ONE_SIDED_FLOWING + ONE_SIDED_PROBE_OUTER_TIMEOUT;
            let probe_fresh: std::collections::HashSet<AntPeerId> = map
                .iter()
                .filter(|(_, entry)| {
                    !confirmed_inside_window(entry, now)
                        && entry.both_stale_probe_at.is_some_and(|at| {
                            now.saturating_duration_since(at) <= probe_fresh_window
                        })
                })
                .map(|(peer, _)| *peer)
                .collect();
            let candidates: std::collections::HashSet<usize> =
                both_stale_candidate_indexes(samples, &probe_fresh)
                    .into_iter()
                    .collect();
            // The immediate rule's peers, minus the shapes this node's
            // own probe sends made.
            degraded = immediate_one_sided_peer_ids(samples, &map, now);
            for (index, sample) in samples.iter().enumerate() {
                if !sample.age.both_directions_stale() {
                    // A failed probe stamps its own send, so the peer
                    // looks one-sided — and, as that stamp ages past the
                    // flowing bound, like neither shape — until it goes
                    // stale again. The receive direction cannot be made
                    // fresh by this node's own probe, so a stale receive
                    // with a live confirmation still degrades (#1419).
                    let confirmation_behind_probe_send =
                        map.get(&sample.peer).is_some_and(|entry| {
                            confirmed_inside_window(entry, now)
                                && direction_stale(sample.age.received_ago)
                        });
                    if confirmation_behind_probe_send {
                        degraded.push(sample.peer);
                    }
                    continue;
                }
                let peer = sample.peer;
                let (probed_inside_window, confirmed_before, confirmed_live) = match map.get(&peer)
                {
                    Some(entry) => (
                        entry.both_stale_probe_at.is_some_and(|at| {
                            now.saturating_duration_since(at) < ONE_SIDED_REDIAL_BACKOFF
                        }),
                        entry.both_stale_confirmed,
                        confirmed_inside_window(entry, now),
                    ),
                    None => (false, false, false),
                };
                if confirmed_live {
                    degraded.push(peer);
                }
                if probed_inside_window {
                    continue;
                }
                // Other peers' traffic gates the first probe of a quiet
                // peer. A peer a probe once named broken stays watched
                // when that traffic stops, so a known failure cannot hide
                // from the view, but only a confirming probe degrades it.
                if candidates.contains(&index) || confirmed_before {
                    to_probe.push(peer);
                    if let Some(at) = map.get(&peer).and_then(|entry| entry.both_stale_probe_at) {
                        probe_ats.insert(peer, at);
                    }
                }
            }
        }
        // One tick probes at most this many peers: never-probed candidates
        // first, then the longest since their last probe, so a large quiet
        // set cannot starve its tail and cannot spend the whole tick on
        // probes.
        order_one_sided_probes(&mut to_probe, &probe_ats);
        // The budget counts flights still running from earlier ticks: a
        // stalled probe keeps one of ant-quic's four endpoint probe slots
        // past the outer bound, so new probes must not stack behind it
        // and squeeze other probe callers out of the budget (#1419).
        let probe_budget =
            ONE_SIDED_PROBES_PER_TICK.saturating_sub(self.live_one_sided_probe_flights());
        to_probe.truncate(probe_budget);
        if !to_probe.is_empty() {
            // ant-quic's own probe bound starts at the reply wait. The
            // send before it can park on stream credit until the QUIC
            // idle timeout, so an outer tokio bound keeps the refresher
            // tick inside the probe budget. The probe runs as its own
            // task: dropping it mid-flight would leave ant-quic's
            // in-flight mark stuck and fail every later probe on that
            // connection, so the bound is applied to a reply channel and
            // the probe always finishes inside ant-quic. Shutdown aborts
            // and joins the detached flights, so none outlives the
            // endpoint. The node handle is taken before that bound, so a
            // lock wait spends no probe budget. The outer bound is one
            // second longer, so ant-quic's own verdict decides whenever
            // it can; only a stall before the reply wait elapses here
            // and counts as a probe timeout.
            let probes = to_probe.iter().map(|peer| async move {
                // `None` means the node is gone: inconclusive, not fresh.
                // Teardown started also means gone: a probe must not hold
                // a Node clone past shutdown.
                if self.shutdown_state.started.load(Ordering::Acquire) {
                    return None;
                }
                let node = self.node.read().await.as_ref().cloned()?;
                let peer = *peer;
                #[cfg(test)]
                let (probes_run, probe_pause) = (
                    Arc::clone(&self.one_sided_probes),
                    Arc::clone(&self.one_sided_probe_pause),
                );
                let (verdict, verdict_rx) = tokio::sync::oneshot::channel();
                let flight = tokio::spawn(async move {
                    #[cfg(test)]
                    {
                        probes_run.fetch_add(1, Ordering::Relaxed);
                        let pause = *probe_pause
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        if !pause.is_zero() {
                            tokio::time::sleep(pause).await;
                        }
                    }
                    let result = node.probe_peer(&peer, ONE_SIDED_PROBE_TIMEOUT).await;
                    // The waiter may be gone: the probe still finishes, so
                    // ant-quic clears its own in-flight mark.
                    let _ = verdict.send(result);
                });
                self.remember_one_sided_probe_flight(flight);
                match tokio::time::timeout(ONE_SIDED_PROBE_OUTER_TIMEOUT, verdict_rx).await {
                    Ok(Ok(result)) => Some(result),
                    // The flight was aborted without a verdict, for example
                    // by shutdown: not fresh and not evidence of a broken
                    // link.
                    Ok(Err(_aborted)) => None,
                    Err(_elapsed) => Some(Err(ant_quic::NodeError::Endpoint(
                        ant_quic::EndpointError::ProbeTimeout,
                    ))),
                }
            });
            let results = futures::future::join_all(probes).await;
            let mut map = match self.one_sided_repairs.lock() {
                Ok(map) => map,
                Err(poisoned) => poisoned.into_inner(),
            };
            for (peer, result) in to_probe.iter().zip(results) {
                // `None` means the node is gone: inconclusive, not fresh.
                let Some(result) = result else { continue };
                let entry = map.entry(*peer).or_default();
                if entry.last_attempt.is_some_and(|at| at > now) {
                    // A re-dial claimed this peer after the probe began.
                    // The outcome belongs to the link that was torn down,
                    // so it is not written onto the new link.
                    continue;
                }
                apply_one_sided_probe(entry, now, &result);
                // The window check, not the flag alone: an inconclusive
                // probe leaves an expired verdict in place, and that stale
                // flag must not degrade the peer for one tick.
                if confirmed_inside_window(entry, now) {
                    degraded.push(*peer);
                }
            }
        }
        let degraded: std::collections::HashSet<AntPeerId> = degraded.into_iter().collect();
        samples
            .iter()
            .map(|sample| sample.peer)
            .filter(|peer| degraded.contains(peer))
            .collect()
    }

    /// Re-dial each one-sided peer at most once per [`ONE_SIDED_REDIAL_BACKOFF`].
    ///
    /// `samples` is the connected-peer observation, not only the one-sided
    /// subset. A sample that omits the peer keeps its backoff and its
    /// warning. A quiet connected peer is not one-sided, so that sample
    /// clears the warning. A peer whose failed liveness probe confirmed a
    /// both-directions-stale link in
    /// [`Self::resolve_one_sided_peers`] is re-dialled on the same bound.
    /// This path disconnects, then dials. A suppressed peer is not dialled.
    /// The proactive reconnect scheduler waits out the same backoff
    /// ([`Self::one_sided_repair_backoff_remaining`]).
    ///
    /// The health refresher must not await this. [`Self::spawn_one_sided_repair`]
    /// runs it off that tick so peer counts stay current.
    pub(crate) async fn repair_one_sided_links(&self, samples: &[LinkAgeSample]) {
        let peers = {
            let mut map = match self.one_sided_repairs.lock() {
                Ok(map) => map,
                Err(poisoned) => poisoned.into_inner(),
            };
            plan_one_sided_repairs(&mut map, samples, Instant::now())
        };
        for peer in peers {
            let suppressed = self.is_reconnect_suppressed(peer.0);
            let now = Instant::now();
            let both_stale = match self.one_sided_repairs.lock() {
                Ok(map) => map
                    .get(&peer)
                    .is_some_and(|entry| confirmed_inside_window(entry, now)),
                Err(poisoned) => poisoned
                    .into_inner()
                    .get(&peer)
                    .is_some_and(|entry| confirmed_inside_window(entry, now)),
            };
            if self.mark_one_sided_warned(&peer) {
                #[cfg(test)]
                self.one_sided_warnings.fetch_add(1, Ordering::Relaxed);
                warn!(
                    target: "x0x::connect",
                    peer_id_prefix = %hex_prefix(&peer.0, 4),
                    suppressed,
                    "one-sided peer link: {}",
                    if both_stale {
                        "both directions are idle and the liveness probe failed"
                    } else {
                        "one direction is idle while the other direction still has traffic"
                    }
                );
            }
            if suppressed || !self.claim_one_sided_redial(&peer) {
                continue;
            }
            self.redial_one_sided_peer(&peer).await;
        }
        self.prune_gone_one_sided_dial_gates(samples);
    }

    /// Start one repair task if none is running and teardown has not started.
    ///
    /// The caller stores health counts before this returns. A repair that
    /// waits up to 3 s per peer does not delay the next count. Shutdown
    /// aborts and joins the task. Cancellation clears the in-flight flag.
    pub(crate) fn spawn_one_sided_repair(self: &Arc<Self>, samples: Vec<LinkAgeSample>) {
        let mut slot = match self.one_sided_repair_task.lock() {
            Ok(slot) => slot,
            Err(poisoned) => poisoned.into_inner(),
        };
        if self.shutdown_state.started.load(Ordering::Acquire) {
            return;
        }
        if self
            .one_sided_repair_inflight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        if self.shutdown_state.started.load(Ordering::Acquire) {
            self.one_sided_repair_inflight
                .store(false, Ordering::Release);
            return;
        }
        let network = Arc::clone(self);
        let inflight = Arc::clone(&self.one_sided_repair_inflight);
        *slot = Some(tokio::spawn(async move {
            let _guard = OneSidedRepairInflightGuard(inflight);
            network.repair_one_sided_links(&samples).await;
        }));
    }

    /// Whether a one-sided repair task is still marked in flight.
    #[cfg(test)]
    pub(crate) fn one_sided_repair_is_inflight(&self) -> bool {
        self.one_sided_repair_inflight.load(Ordering::Acquire)
    }

    /// The sim link, so a server test can age traffic without a socket.
    #[cfg(test)]
    pub(crate) fn sim_link_for_test(&self) -> Option<Arc<sim::SimLink>> {
        self.sim_link.clone()
    }

    /// Hold the repair dial so a test can observe the scheduler first.
    #[cfg(test)]
    pub(crate) fn pause_one_sided_redial_for_test(&self, pause: Duration) {
        *self
            .one_sided_redial_pause
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = pause;
    }

    /// Hold a both-stale liveness probe past the outer bound, so a test
    /// can observe the elapsed case.
    #[cfg(test)]
    pub(crate) fn pause_one_sided_probe_for_test(&self, pause: Duration) {
        *self
            .one_sided_probe_pause
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = pause;
    }

    /// Track one detached probe flight so shutdown can abort and join it
    /// (#1419). Finished flights are reaped on the way in.
    fn remember_one_sided_probe_flight(&self, flight: tokio::task::JoinHandle<()>) {
        let mut flights = match self.one_sided_probe_flights.lock() {
            Ok(flights) => flights,
            Err(poisoned) => poisoned.into_inner(),
        };
        // A flight that arrives after teardown emptied the list is
        // aborted at once, so none holds a Node clone past shutdown.
        if self.shutdown_state.started.load(Ordering::Acquire) {
            flight.abort();
            return;
        }
        flights.retain(|flight| !flight.is_finished());
        flights.push(flight);
    }

    /// How many detached probe flights are still running (#1419).
    ///
    /// Finished flights are pruned, the same as on insert, so a stalled
    /// flight from an earlier tick counts against the next tick's probe
    /// budget until it ends.
    fn live_one_sided_probe_flights(&self) -> usize {
        let mut flights = match self.one_sided_probe_flights.lock() {
            Ok(flights) => flights,
            Err(poisoned) => poisoned.into_inner(),
        };
        flights.retain(|flight| !flight.is_finished());
        flights.len()
    }

    fn mark_one_sided_warned(&self, peer: &AntPeerId) -> bool {
        let mut map = match self.one_sided_repairs.lock() {
            Ok(map) => map,
            Err(poisoned) => poisoned.into_inner(),
        };
        let entry = map.entry(*peer).or_default();
        if entry.warned {
            false
        } else {
            entry.warned = true;
            true
        }
    }

    fn claim_one_sided_redial(&self, peer: &AntPeerId) -> bool {
        let mut map = match self.one_sided_repairs.lock() {
            Ok(map) => map,
            Err(poisoned) => poisoned.into_inner(),
        };
        let entry = map.entry(*peer).or_default();
        let due = entry.last_attempt.is_none_or(|at| {
            Instant::now().saturating_duration_since(at) >= ONE_SIDED_REDIAL_BACKOFF
        });
        if !due {
            return false;
        }
        entry.last_attempt = Some(Instant::now());
        // The scheduler may already be inside its cache wait or a dial.
        // Cancel that attempt. It drops the shared permit without another
        // candidate or fallback call.
        if let Some(token) = entry.scheduler_cancel.take() {
            token.cancel();
        }
        true
    }

    /// Clear the both-stale probe verdict for `peer` (#1419).
    ///
    /// A successful re-dial spends the verdict: the next resolver pass
    /// probes the new link instead of reusing the old failure, so a healed
    /// peer leaves the degraded set at once. The warning flag is not
    /// cleared here. A later sample that carries traffic is recovery and
    /// clears it. A later quiet sample can also clear it before the next
    /// probe, so a link that breaks again without carrying traffic can
    /// warn again inside the window.
    fn spend_one_sided_probe_verdict(&self, peer: &AntPeerId) {
        let mut map = match self.one_sided_repairs.lock() {
            Ok(map) => map,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(entry) = map.get_mut(peer) {
            entry.both_stale_confirmed = false;
            entry.both_stale_confirmed_at = None;
            entry.both_stale_probe_at = None;
        }
    }

    /// Claim the repair window without dialling, so a test can interleave
    /// the claim with the scheduler's cache wait.
    #[cfg(test)]
    pub(crate) fn claim_one_sided_redial_for_test(&self, peer: &AntPeerId) -> bool {
        self.claim_one_sided_redial(peer)
    }

    async fn redial_one_sided_peer(&self, peer: &AntPeerId) {
        let prefix = hex_prefix(&peer.0, 4);
        let gate = self.one_sided_dial_gate(*peer);
        let permit_gate = Arc::clone(&gate);
        let dial = async {
            // Same permit the scheduler holds across its cache wait and
            // both dials. This wait is inside the 3 s bound: a cancelled
            // scheduler attempt drops the permit instead of finishing a
            // competing dial.
            let _permit = permit_gate.lock_owned().await;
            if self.is_connected(peer).await {
                if let Err(error) = self.disconnect(peer).await {
                    debug!(
                        target: "x0x::connect",
                        peer_id_prefix = %prefix,
                        %error,
                        "disconnect before one-sided re-dial failed; dialling anyway"
                    );
                }
            }
            // The disconnect above is reconnect-eligible. The claim already
            // recorded `last_attempt`, so the proactive scheduler waits out
            // the backoff instead of dialling on its 1 s ladder. The pause
            // is zero outside tests.
            #[cfg(test)]
            {
                let pause = *self
                    .one_sided_redial_pause
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if !pause.is_zero() {
                    tokio::time::sleep(pause).await;
                }
            }
            #[cfg(test)]
            self.one_sided_redials.fetch_add(1, Ordering::Relaxed);
            self.connect_peer(*peer).await
        };
        match tokio::time::timeout(ONE_SIDED_REDIAL_TIMEOUT, dial).await {
            Ok(Ok(_)) => {
                // The dial spent the probe verdict: a new connection is
                // up, so the old both-stale confirmation must not keep
                // the peer degraded for the rest of the window. The
                // warning flag is not cleared here; see
                // [`Self::spend_one_sided_probe_verdict`].
                self.spend_one_sided_probe_verdict(peer);
                info!(
                    target: "x0x::connect",
                    peer_id_prefix = %prefix,
                    "one-sided peer link re-dialled"
                );
            }
            Ok(Err(error)) => {
                info!(
                    target: "x0x::connect",
                    peer_id_prefix = %prefix,
                    %error,
                    "one-sided peer link re-dial failed"
                );
            }
            Err(_) => {
                info!(
                    target: "x0x::connect",
                    peer_id_prefix = %prefix,
                    timeout_secs = ONE_SIDED_REDIAL_TIMEOUT.as_secs(),
                    "one-sided peer link re-dial timed out"
                );
            }
        }
        self.drop_idle_one_sided_dial_gate(peer, &gate);
    }

    /// X0X-0075 Part C wiring: qlog-style transport telemetry for a live peer.
    /// Companion to `connection_health` — health answers "is the lifecycle
    /// live?", this snapshot answers "how is the path performing right now?".
    /// Returns `None` when the network node is not yet initialised or the
    /// peer has no live connection.
    pub async fn connection_transport_stats(
        &self,
        peer_id: AntPeerId,
    ) -> Option<ant_quic::ConnectionTransportStats> {
        let node = self.node.read().await.as_ref().cloned()?;
        node.quic()?.connection_transport_stats(&peer_id).await
    }

    /// Send data and wait for the remote receive pipeline to acknowledge
    /// (ant-quic 0.27.1 #172). Returns `None` when the network node is not
    /// yet initialised.
    pub async fn send_with_receive_ack(
        &self,
        peer_id: AntPeerId,
        data: &[u8],
        timeout: std::time::Duration,
    ) -> Option<Result<(), ant_quic::NodeError>> {
        self.send_with_receive_ack_with_class(peer_id, data, timeout, UploadClass::BriefWait)
            .await
    }

    /// Like [`Self::send_with_receive_ack`], governed under an explicit [`UploadClass`].
    pub(crate) async fn send_with_receive_ack_with_class(
        &self,
        peer_id: AntPeerId,
        data: &[u8],
        timeout: std::time::Duration,
        upload_class: UploadClass,
    ) -> Option<Result<(), ant_quic::NodeError>> {
        let reservation = self
            .upload_cap
            .acquire(upload_class, u64::try_from(data.len()).unwrap_or(u64::MAX))
            .await;
        if let Err(e) = self.get_or_connect_pooled_peer(&peer_id).await {
            return Some(Err(ant_quic::NodeError::Connection(e.to_string())));
        }
        if self.strict_plane_gate_blocks_direct(&peer_id) {
            return Some(Err(ant_quic::NodeError::Connection(
                PLANE_HELLO_REQUIRED_ERR.to_string(),
            )));
        }
        let node = self.node.read().await.as_ref().cloned()?;
        let result = node.send_with_receive_ack(&peer_id, data, timeout).await;
        if result.is_ok() {
            let bytes = u64::try_from(data.len()).unwrap_or(u64::MAX);
            self.bandwidth.record_sent(BandwidthKind::Direct, bytes);
            reservation.commit(bytes);
            self.note_connection_pool_activity(peer_id).await;
        }
        Some(result)
    }

    /// Subscribe to lifecycle events for all peers (ant-quic 0.27.1 #171).
    pub async fn subscribe_all_peer_events(
        &self,
    ) -> Option<tokio::sync::broadcast::Receiver<(ant_quic::PeerId, ant_quic::PeerLifecycleEvent)>>
    {
        let node = self.node.read().await.as_ref().cloned()?;
        Some(node.subscribe_all_peer_events())
    }

    /// Subscribe to raw ant-quic endpoint events, returning `None` if no QUIC
    /// endpoint is active.
    pub(crate) async fn subscribe_p2p_events(
        &self,
    ) -> Option<tokio::sync::broadcast::Receiver<ant_quic::P2pEvent>> {
        let node = self.node.read().await.as_ref().cloned()?;
        node.quic().map(ant_quic::Node::subscribe_raw)
    }

    /// Get current network statistics.
    ///
    /// # Returns
    ///
    /// Network statistics for this node.
    pub async fn stats(&self) -> NetworkStats {
        let Some(node) = self.node.read().await.as_ref().cloned() else {
            return NetworkStats::default();
        };
        let Some(quic) = node.quic() else {
            return NetworkStats::default();
        };
        let status = quic.status().await;
        NetworkStats {
            total_connections: status.direct_connections + status.relayed_connections,
            active_connections: status.active_connections as u32,
            bytes_sent: status.relay_bytes_forwarded,
            // `ant_quic::NodeStatus` (ant-quic 0.27.33) exposes no
            // inbound byte counter — its only byte-related field is
            // `relay_bytes_forwarded` (bytes this node forwarded as a relay
            // for other peers). bytes_received stays zero until upstream
            // adds one. Wiring a fake value here would silently misreport.
            bytes_received: 0,
            peer_count: status.connected_peers,
        }
    }

    /// Get the number of active connections.
    ///
    /// # Returns
    ///
    /// The number of currently connected peers.
    pub async fn connection_count(&self) -> usize {
        let Some(node) = self.node.read().await.as_ref().cloned() else {
            return 0;
        };
        node.connection_count().await
    }

    /// Subscribe to network events.
    ///
    /// Returns a receiver that will receive all network events
    /// including peer connections, disconnections, and errors.
    ///
    /// # Returns
    ///
    /// A receiver for network events.
    pub fn subscribe(&self) -> broadcast::Receiver<NetworkEvent> {
        self.event_sender.subscribe()
    }

    /// Return this node's latest proactive MASQUE relay public address, if
    /// ant-quic has established one via `P2pEvent::RelayEstablished`.
    #[must_use]
    pub fn relay_public_addr(&self) -> Option<SocketAddr> {
        *self
            .relay_public_addr
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// Return the cached proactive MASQUE relay public address when the relay
    /// host is still connected and this node does not currently have verified
    /// global direct reachability.
    ///
    /// Clears the slot only when the relay host is disconnected (where ant-quic
    /// will re-emit `P2pEvent::RelayEstablished` after re-establishing); while
    /// global direct reachability holds, advertising is suppressed without
    /// clearing the slot so the live relay resumes automatically if direct
    /// reachability expires.
    pub async fn active_relay_public_addr(&self) -> Option<SocketAddr> {
        let _ = self.relay_public_addr()?;
        let can_receive_direct_global = self.node_status().await.is_some_and(|status| {
            status.can_receive_direct
                && status.direct_reachability_scope == Some(ant_quic::ReachabilityScope::Global)
        });
        let connected_ips: Vec<std::net::IpAddr> = self
            .connected_peer_origins()
            .await
            .into_iter()
            .filter_map(|origin| origin.remote_addr.map(|a| normalize_v4_mapped_addr(a).ip()))
            .collect();
        let prev = self.relay_public_addr();
        let active = Self::resolve_active_relay_public_addr(
            &self.relay_public_addr,
            &self.relay_public_addr_notify,
            can_receive_direct_global,
            &connected_ips,
        );
        if prev.is_some() && self.relay_public_addr().is_none() {
            if let Some(cleared) = prev {
                tracing::info!(
                    relay_public_addr = %cleared,
                    "retracted stale MASQUE relay public address after relay disconnect"
                );
            }
        }
        active
    }

    /// Notifier woken whenever [`Self::relay_public_addr`] changes.
    #[must_use]
    pub fn relay_public_addr_notifier(&self) -> Arc<tokio::sync::Notify> {
        Arc::clone(&self.relay_public_addr_notify)
    }

    pub(crate) fn remote_ip_matches_relay_host(
        remote: std::net::IpAddr,
        relay_ip: std::net::IpAddr,
    ) -> bool {
        if remote == relay_ip {
            return true;
        }
        // Match RFC 6052 well-known NAT64 (64:ff9b::/96) synthesized IPv6 peers
        // against the relay server's reported IPv4 public address.
        if let (std::net::IpAddr::V6(v6), std::net::IpAddr::V4(v4)) = (remote, relay_ip) {
            let segs = v6.segments();
            if segs[0] == 0x0064
                && segs[1] == 0xff9b
                && segs[2] == 0
                && segs[3] == 0
                && segs[4] == 0
                && segs[5] == 0
            {
                let embedded = std::net::Ipv4Addr::new(
                    (segs[6] >> 8) as u8,
                    (segs[6] & 0xff) as u8,
                    (segs[7] >> 8) as u8,
                    (segs[7] & 0xff) as u8,
                );
                return embedded == v4;
            }
        }
        false
    }

    fn resolve_active_relay_public_addr(
        slot: &Mutex<Option<SocketAddr>>,
        notify: &tokio::sync::Notify,
        can_receive_direct_global: bool,
        connected_remote_ips: &[std::net::IpAddr],
    ) -> Option<SocketAddr> {
        let cached = (*slot.lock().unwrap_or_else(|e| e.into_inner()))?;
        let relay_connected = connected_remote_ips
            .iter()
            .any(|&remote| Self::remote_ip_matches_relay_host(remote, cached.ip()));
        if !relay_connected {
            let _ = Self::clear_relay_public_addr(slot, notify);
            return None;
        }
        if can_receive_direct_global {
            return None;
        }
        Some(cached)
    }

    fn record_relay_public_addr(
        slot: &Mutex<Option<SocketAddr>>,
        notify: &tokio::sync::Notify,
        relay_addr: SocketAddr,
    ) -> bool {
        let normalized = normalize_v4_mapped_addr(relay_addr);
        let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
        if *guard == Some(normalized) {
            return false;
        }
        *guard = Some(normalized);
        drop(guard);
        notify.notify_one();
        true
    }

    fn clear_relay_public_addr(
        slot: &Mutex<Option<SocketAddr>>,
        notify: &tokio::sync::Notify,
    ) -> Option<SocketAddr> {
        let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
        let prev = guard.take()?;
        drop(guard);
        notify.notify_one();
        Some(prev)
    }

    fn spawn_relay_addr_watcher(
        &self,
        mut raw_events: tokio::sync::broadcast::Receiver<ant_quic::P2pEvent>,
    ) -> tokio::task::JoinHandle<()> {
        let node = Arc::clone(&self.node);
        let slot = Arc::clone(&self.relay_public_addr);
        let notify = Arc::clone(&self.relay_public_addr_notify);
        let teardown = self.shutdown_state.teardown.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = teardown.cancelled() => break,
                    event = raw_events.recv() => match event {
                        Ok(ant_quic::P2pEvent::RelayEstablished { relay_addr }) => {
                            if Self::record_relay_public_addr(&slot, &notify, relay_addr) {
                                tracing::info!(
                                    relay_public_addr = %normalize_v4_mapped_addr(relay_addr),
                                    "recorded proactive MASQUE relay public address for discovery"
                                );
                            }
                        }
                        Ok(ant_quic::P2pEvent::PeerDisconnected { .. }) => {
                            let cached = *slot.lock().unwrap_or_else(|e| e.into_inner());
                            if let Some(cached) = cached {
                                let quic_node = {
                                    let guard = node.read().await;
                                    guard.as_ref().and_then(LinkNode::quic).cloned()
                                };
                                let still_connected = match quic_node {
                                    Some(q) => q.connected_peers().await.into_iter().any(|p| {
                                        matches!(
                                            p.remote_addr,
                                            TransportAddr::Udp(addr)
                                                if Self::remote_ip_matches_relay_host(
                                                    normalize_v4_mapped_addr(addr).ip(),
                                                    cached.ip(),
                                                )
                                        )
                                    }),
                                    None => false,
                                };
                                if !still_connected {
                                    if let Some(cleared) =
                                        Self::clear_relay_public_addr(&slot, &notify)
                                    {
                                        tracing::info!(
                                            relay_public_addr = %cleared,
                                            "cleared MASQUE relay public address after relay host disconnected"
                                        );
                                    }
                                }
                            }
                        }
                        Ok(_) => {}
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    },
                }
            }
        })
    }

    /// Emit a network event to all subscribers.
    ///
    /// # Arguments
    ///
    /// * `event` - The event to emit.
    pub fn emit_event(&self, event: NetworkEvent) {
        // Do not clear last_disconnect_reason on PeerConnected here: a dial can
        // emit it after the link already closed; Agent clears it once verified live.
        match &event {
            NetworkEvent::PeerConnected { peer_id, .. } => {
                self.clear_feeler_probe_close(*peer_id);
            }
            NetworkEvent::PeerDisconnected { peer_id, reason } => {
                self.record_disconnect_reason(*peer_id, *reason);
            }
            _ => {}
        }
        let _ = self.event_sender.send(event);
    }

    /// Snapshot x0x-side connection-pool diagnostics.
    #[must_use]
    pub fn connection_pool_diagnostics(&self) -> ConnectionPoolDiagnosticsSnapshot {
        self.connection_pool.snapshot()
    }

    async fn note_connection_pool_activity(&self, peer_id: AntPeerId) {
        let evicted = self.connection_pool.note_activity(peer_id);
        self.disconnect_pool_candidates(evicted, "lru").await;
    }

    async fn get_or_connect_pooled_peer(&self, peer_id: &AntPeerId) -> NetworkResult<()> {
        if let Err(e) = self.ensure_peer_send_ready(peer_id).await {
            self.connection_pool.record_establish_failure();
            return Err(e);
        }
        self.note_connection_pool_activity(*peer_id).await;
        Ok(())
    }

    /// Upper bound on tracked authenticated sessions. Mirrors the
    /// connection-pool cap: a zero config falls back to the default.
    fn session_registry_cap(&self) -> usize {
        self.effective_max_connections()
    }

    /// Connection pool cap in effect: a configured `0` means
    /// [`DEFAULT_MAX_CONNECTIONS`].
    #[must_use]
    pub fn effective_max_connections(&self) -> usize {
        effective_max_connections_for(self.config.max_connections)
    }

    /// Current `(ant generation, SG token)` for a peer with a live, open QUIC
    /// connection, minting/reusing a registry entry as needed. Returns `None`
    /// once network teardown has started (#1277).
    ///
    /// A returned entry proves: a non-sentinel current ant generation, a
    /// non-closed retained QUIC connection whose stable id matches the one
    /// recorded with the token, and the same ant generation observed before
    /// and after the registry lock. Eviction is LRU over closed connections
    /// first, then oldest-used, bounded by `max_peers`.
    fn current_session_for_peer(
        node: &LinkNode,
        registry: &Arc<Mutex<AuthenticatedSessions>>,
        max_peers: usize,
        ant_peer: &AntPeerId,
    ) -> Option<(u64, AuthenticatedSession)> {
        if max_peers == 0 {
            return None;
        }
        let ant_generation = node.current_connection_generation(ant_peer)?;
        if ant_generation == STALE_GENERATION_SENTINEL {
            return None;
        }
        let connection = node.session_connection(ant_peer)?;
        if connection.is_closed()
            || node.current_connection_generation(ant_peer) != Some(ant_generation)
        {
            return None;
        }
        let mut sessions = registry.lock().ok()?;
        // #1277: once teardown has started, resolve nothing and insert
        // nothing. A send that took its `LinkNode` before teardown can reach
        // here after the teardown clear while its connection is still open;
        // this check, under the lock the clear takes, keeps that connection
        // out of the registry.
        if sessions.closed() {
            return None;
        }
        if let Some(entry) = sessions.peers.get_mut(ant_peer) {
            if entry.connection.stable_id() == connection.stable_id()
                && entry.ant_generation == ant_generation
            {
                entry.last_used = Instant::now();
                return Some((ant_generation, entry.token));
            }
        }
        let next = sessions.next.checked_add(1)?;
        sessions
            .peers
            .retain(|_, entry| !entry.connection.is_closed());
        if sessions.peers.len() >= max_peers && !sessions.peers.contains_key(ant_peer) {
            let oldest = sessions
                .peers
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(peer, _)| *peer)?;
            sessions.peers.remove(&oldest);
        }
        sessions.next = next;
        let token = AuthenticatedSession {
            peer: ant_to_gossip_peer_id(ant_peer),
            generation: next,
        };
        sessions.peers.insert(
            *ant_peer,
            SessionEntry {
                connection,
                ant_generation,
                token,
                last_used: Instant::now(),
            },
        );
        Some((ant_generation, token))
    }

    async fn disconnect_pool_candidates(&self, peer_ids: Vec<AntPeerId>, reason: &'static str) {
        if peer_ids.is_empty() {
            return;
        }

        let Some(node) = self.node.read().await.as_ref().cloned() else {
            return;
        };
        disconnect_pool_candidates(
            &node,
            &self.event_sender,
            &self.connection_pool,
            self.reconnect_suppressions.as_ref(),
            self.last_disconnect_reasons.as_ref(),
            peer_ids,
            reason,
        )
        .await;
    }

    async fn connected_peer_snapshot(
        &self,
        peer_id: &AntPeerId,
    ) -> Option<(Option<SocketAddr>, Duration)> {
        let node = self.require_node().await.ok()?;
        let now = Instant::now();
        node.connected_peers()
            .await
            .into_iter()
            .find(|conn| conn.peer_id == *peer_id)
            .map(|conn| {
                let addr = match conn.remote_addr {
                    TransportAddr::Udp(addr) => Some(addr),
                    _ => None,
                };
                (addr, now.saturating_duration_since(conn.last_activity))
            })
    }

    /// Issue #120: transport-observed origin token for a connected peer —
    /// the same live connection-table data `Self::connected_peer_snapshot`
    /// reads (and `add_from_connection` enriches the bootstrap cache from),
    /// coarsened via [`crate::connectivity::ObservedOrigin`].
    ///
    /// Returns `None` when the peer is not in the live table, when the
    /// connection is not UDP, or when the observed IP carries no origin
    /// information (loopback / unspecified). Callers MUST gate on
    /// `observed_prefix_enabled` before invoking; the token is surfaced only
    /// on point-to-point DM surfaces, never on gossip/announce/`/peers`.
    pub async fn observed_peer_origin(
        &self,
        peer_id: &AntPeerId,
    ) -> Option<crate::connectivity::ObservedOrigin> {
        let node = self.require_node().await.ok()?;
        node.connected_peers()
            .await
            .into_iter()
            .find(|conn| conn.peer_id == *peer_id)
            .and_then(|conn| {
                let addr = match conn.remote_addr {
                    TransportAddr::Udp(addr) => addr,
                    _ => return None,
                };
                crate::connectivity::ObservedOrigin::from_observed(
                    addr.ip(),
                    matches!(conn.traversal_method, ant_quic::TraversalMethod::Relay),
                )
            })
    }

    /// Return `true` when the live QUIC connection to `peer_id` currently uses
    /// a transport-level relay (`TraversalMethod::Relay`, e.g., MASQUE).
    pub(crate) async fn is_peer_relayed(&self, peer_id: &AntPeerId) -> bool {
        let Some(node) = self.node.read().await.as_ref().cloned() else {
            return false;
        };
        node.connected_peers()
            .await
            .into_iter()
            .find(|conn| conn.peer_id == *peer_id)
            .is_some_and(|conn| matches!(conn.traversal_method, ant_quic::TraversalMethod::Relay))
    }

    fn peer_needs_pre_send_probe(
        health: &ant_quic::ConnectionHealth,
        idle_for: Duration,
        last_ready_elapsed: Option<Duration>,
    ) -> bool {
        if !health.connected || health.reader_task_active != Some(true) {
            return true;
        }
        if last_ready_elapsed.is_some_and(|elapsed| elapsed < PRE_SEND_LIVENESS_COOLDOWN) {
            return false;
        }
        idle_for >= PRE_SEND_LIVENESS_IDLE_THRESHOLD
    }

    async fn refresh_peer_connection(
        &self,
        peer_id: &AntPeerId,
        fallback_addr: Option<SocketAddr>,
        reason: String,
    ) -> NetworkResult<()> {
        tracing::warn!(
            target: "x0x::connect",
            peer_id_prefix = %crate::logging::LogTransportPeerId::from(peer_id),
            fallback_addr = ?fallback_addr
                .map(|a| crate::logging::LogHexId::addr(&a.to_string()).to_string()),
            reason,
            "refreshing peer connection before send"
        );

        if self.is_connected(peer_id).await {
            if let Err(e) = self.disconnect(peer_id).await {
                tracing::debug!(
                    target: "x0x::connect",
                    peer_id_prefix = %hex_prefix(&peer_id.0, 4),
                    error = %e,
                    "disconnect before peer refresh failed; continuing with reconnect"
                );
            }
        }

        let cache_result = tokio::time::timeout(
            PRE_SEND_RECONNECT_TIMEOUT,
            self.dial_cached_peer_now(*peer_id, DialCaller::here("send_refresh")),
        )
        .await;

        match cache_result {
            Ok(Ok(_)) => Ok(()),
            Err(_) => {
                let Some(addr) = fallback_addr else {
                    return Err(NetworkError::ConnectionTimeout {
                        peer_id: peer_id.0,
                        timeout: PRE_SEND_RECONNECT_TIMEOUT,
                    });
                };

                // #398: peer-authenticated dial so a NATed peer can be
                // re-reached via the punch/relay ladder instead of a doomed
                // direct dial to a stale address.
                match tokio::time::timeout(
                    PRE_SEND_RECONNECT_TIMEOUT,
                    self.connect_peer_with_addrs(*peer_id, vec![addr]),
                )
                .await
                {
                    Ok(Ok((_, connected_peer))) if connected_peer == *peer_id => Ok(()),
                    Ok(Ok((_, connected_peer))) => Err(NetworkError::ConnectionFailed(format!(
                        "peer refresh at {addr} connected to unexpected peer {:?}",
                        connected_peer
                    ))),
                    Ok(Err(addr_err)) => Err(NetworkError::ConnectionFailed(format!(
                        "peer refresh timed out via cache after {:?} and fallback {addr} failed ({addr_err})",
                        PRE_SEND_RECONNECT_TIMEOUT
                    ))),
                    Err(_) => Err(NetworkError::ConnectionTimeout {
                        peer_id: peer_id.0,
                        timeout: PRE_SEND_RECONNECT_TIMEOUT,
                    }),
                }
            }
            Ok(Err(cache_err)) => {
                let Some(addr) = fallback_addr else {
                    return Err(cache_err);
                };

                // #398: peer-authenticated dial (see branch above).
                match tokio::time::timeout(
                    PRE_SEND_RECONNECT_TIMEOUT,
                    self.connect_peer_with_addrs(*peer_id, vec![addr]),
                )
                .await
                {
                    Ok(Ok((_, connected_peer))) if connected_peer == *peer_id => Ok(()),
                    Ok(Ok((_, connected_peer))) => Err(NetworkError::ConnectionFailed(format!(
                        "peer refresh at {addr} connected to unexpected peer {:?}",
                        connected_peer
                    ))),
                    Ok(Err(addr_err)) => Err(NetworkError::ConnectionFailed(format!(
                        "peer refresh failed via cache ({cache_err}) and fallback {addr} ({addr_err})"
                    ))),
                    Err(_) => Err(NetworkError::ConnectionTimeout {
                        peer_id: peer_id.0,
                        timeout: PRE_SEND_RECONNECT_TIMEOUT,
                    }),
                }
            }
        }
    }

    fn liveness_lock_for_peer(
        &self,
        peer_id: AntPeerId,
    ) -> NetworkResult<Arc<tokio::sync::Mutex<()>>> {
        let mut locks = self.liveness_locks.lock().map_err(|_| {
            NetworkError::NodeCreation("peer liveness lock map poisoned".to_string())
        })?;
        Ok(locks
            .entry(peer_id)
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone())
    }

    fn maybe_remove_liveness_lock(&self, peer_id: &AntPeerId, lock: &Arc<tokio::sync::Mutex<()>>) {
        if Arc::strong_count(lock) > 2 {
            return;
        }
        let Ok(mut locks) = self.liveness_locks.lock() else {
            return;
        };
        if Arc::strong_count(lock) > 2 {
            return;
        }
        let should_remove = match locks.get(peer_id) {
            Some(stored) => Arc::ptr_eq(stored, lock),
            None => false,
        };
        if should_remove {
            locks.remove(peer_id);
        }
    }

    fn peer_liveness_ready_elapsed(&self, peer_id: &AntPeerId) -> NetworkResult<Option<Duration>> {
        let ready = self.liveness_last_ready.lock().map_err(|_| {
            NetworkError::NodeCreation("peer liveness cooldown map poisoned".to_string())
        })?;
        let now = Instant::now();
        Ok(ready
            .get(peer_id)
            .map(|last_ready| now.saturating_duration_since(*last_ready)))
    }

    fn remember_peer_send_ready(&self, peer_id: AntPeerId) -> NetworkResult<()> {
        let mut ready = self.liveness_last_ready.lock().map_err(|_| {
            NetworkError::NodeCreation("peer liveness cooldown map poisoned".to_string())
        })?;
        let now = Instant::now();
        if ready.len() >= LIVENESS_STATE_MAX_PEERS && !ready.contains_key(&peer_id) {
            ready.retain(|_, last_ready| {
                now.saturating_duration_since(*last_ready) <= PRE_SEND_LIVENESS_COOLDOWN
            });
            if ready.len() >= LIVENESS_STATE_MAX_PEERS {
                return Ok(());
            }
        }
        ready.insert(peer_id, now);
        Ok(())
    }

    async fn peer_needs_send_readiness_repair(&self, peer_id: &AntPeerId) -> NetworkResult<bool> {
        let Some((_fallback_addr, idle_for)) = self.connected_peer_snapshot(peer_id).await else {
            return Ok(true);
        };

        let health = self
            .connection_health(*peer_id)
            .await
            .ok_or_else(|| NetworkError::NodeCreation("Node not initialized".to_string()))?;
        let last_ready_elapsed = self.peer_liveness_ready_elapsed(peer_id)?;
        Ok(Self::peer_needs_pre_send_probe(
            &health,
            idle_for,
            last_ready_elapsed,
        ))
    }

    /// Drive a bounded single-flight readiness repair for a peer.
    ///
    /// Called from both gossip and raw-DM send paths when the peer's
    /// connection looks idle, broken, or absent. Per-peer mutex
    /// (`liveness_lock_for_peer`) plus a global semaphore
    /// (`liveness_repair_semaphore`, see X0X-0031) keep concurrent fanout from
    /// stampeding the same peer with simultaneous reconnects. When
    /// `connected_peer_snapshot` returns `None` (peer not in the live table at
    /// all, e.g. dropped after idle), the inner repair drops into
    /// `connect_cached_peer`, which dials cached addresses from the bootstrap
    /// cache.
    pub async fn ensure_peer_send_ready(&self, peer_id: &AntPeerId) -> NetworkResult<()> {
        if !self.peer_needs_send_readiness_repair(peer_id).await? {
            return Ok(());
        }

        let lock = self.liveness_lock_for_peer(*peer_id)?;
        let guard = lock.lock().await;
        let permit = self
            .liveness_repair_semaphore
            .acquire()
            .await
            .map_err(|_| {
                NetworkError::NodeCreation("peer liveness repair semaphore closed".to_string())
            })?;

        let result = if !self.peer_needs_send_readiness_repair(peer_id).await? {
            Ok(())
        } else {
            self.ensure_peer_send_ready_inner(peer_id).await
        };
        drop(permit);
        drop(guard);
        self.maybe_remove_liveness_lock(peer_id, &lock);
        result
    }

    async fn ensure_peer_send_ready_inner(&self, peer_id: &AntPeerId) -> NetworkResult<()> {
        let Some((fallback_addr, idle_for)) = self.connected_peer_snapshot(peer_id).await else {
            self.dial_cached_peer_now(*peer_id, DialCaller::here("send_ready"))
                .await?;
            self.remember_peer_send_ready(*peer_id)?;
            return Ok(());
        };

        let health = self
            .connection_health(*peer_id)
            .await
            .ok_or_else(|| NetworkError::NodeCreation("Node not initialized".to_string()))?;
        let last_ready_elapsed = self.peer_liveness_ready_elapsed(peer_id)?;
        if !Self::peer_needs_pre_send_probe(&health, idle_for, last_ready_elapsed) {
            return Ok(());
        }

        if health.connected && health.reader_task_active == Some(true) {
            match self
                .probe_peer(*peer_id, PRE_SEND_LIVENESS_PROBE_TIMEOUT)
                .await
            {
                Some(Ok(rtt)) => {
                    tracing::debug!(
                        target: "x0x::connect",
                        peer_id_prefix = %hex_prefix(&peer_id.0, 4),
                        idle_ms = idle_for.as_millis() as u64,
                        rtt_ms = rtt.as_millis() as u64,
                        "pre-send liveness probe succeeded"
                    );
                    self.remember_peer_send_ready(*peer_id)?;
                    return Ok(());
                }
                Some(Err(e)) => {
                    if pre_send_probe_error_is_inconclusive(&e) {
                        // A busy endpoint is no evidence the link is dead
                        // (31 Oct ruling: `ProbeOverBudget` is no
                        // evidence). The send itself decides.
                        tracing::debug!(
                            target: "x0x::connect",
                            peer_id_prefix = %hex_prefix(&peer_id.0, 4),
                            "pre-send liveness probe inconclusive: endpoint probe budget full"
                        );
                        self.remember_peer_send_ready(*peer_id)?;
                        return Ok(());
                    }
                    self.refresh_peer_connection(
                        peer_id,
                        fallback_addr,
                        format!("probe failed: {e}"),
                    )
                    .await?;
                    self.remember_peer_send_ready(*peer_id)?;
                    return Ok(());
                }
                None => {
                    return Err(NetworkError::NodeCreation(
                        "Node not initialized".to_string(),
                    ));
                }
            }
        }

        self.refresh_peer_connection(
            peer_id,
            fallback_addr,
            "connection health not send-ready".to_string(),
        )
        .await?;
        self.remember_peer_send_ready(*peer_id)?;
        Ok(())
    }

    /// Connect to a cached peer using its expected peer ID.
    ///
    /// Tries the cached addresses for `peer_id` until one resolves back to the
    /// same authenticated peer. Stale cache entries that now point at a
    /// different peer are rejected.
    ///
    /// Each dial is **peer-authenticated** (`connect_peer_with_addrs`), never
    /// address-only: the HolePunch strategy refuses to coordinate without the
    /// target's PeerId, so an address-only dial cannot traverse NAT even when
    /// the PeerId is known (issue #295).
    ///
    /// # Errors
    ///
    /// Returns `NetworkError` if the peer is not cached or none of its cached
    /// addresses lead back to the expected peer. #1112 (round 22): cached
    /// candidates the pin verdict refuses for this identity are never
    /// socketed — a fully poisoned row fails without a dial — and an answered
    /// landing on a pinned seed address outside its pin set is refused and
    /// closed by the peer-authenticated dial underneath (`connect_peer_with_addrs`).
    ///
    /// This is a background redial, so it is also refused while the peer is in
    /// dead-peer backoff (#2595), unless this node has no connection at all.
    #[track_caller]
    pub fn connect_cached_peer(
        &self,
        peer_id: AntPeerId,
    ) -> impl std::future::Future<Output = NetworkResult<SocketAddr>> + Send + '_ {
        let caller = DialCaller::here("cached_peer");
        async move {
            self.refuse_if_held(&peer_id, caller).await?;
            self.dial_cached_peer_now(peer_id, caller).await
        }
    }

    async fn dial_cached_peer_now(
        &self,
        peer_id: AntPeerId,
        caller: DialCaller,
    ) -> NetworkResult<SocketAddr> {
        // Issue #292 invariant C: the gate outranks the connected
        // fast-path below — a suppressed peer refuses even while a
        // transient transport winner exists, and never refreshes the
        // tombstone doing so.
        self.dial_gated(&peer_id, "cached_peer").await?;

        // #484: never dial SELF from the cache — the observed failure had
        // this node redial its own cached entry (and select itself as an
        // "optimized relay") after a restart.
        {
            let node_guard = self.node.read().await;
            if let Some(node) = node_guard.as_ref() {
                if node.peer_id() == peer_id {
                    return Err(NetworkError::ConnectionFailed(
                        "#484: refusing to dial self from the bootstrap cache".to_string(),
                    ));
                }
            }
        }

        let node = self.node.read().await.as_ref().cloned();
        if let Some(node) = node {
            if let Some((addr, _)) = self.existing_connection(&node, &peer_id).await {
                // #1112 (round 23, Codex P2: the connected fast path
                // bypassed pin enforcement): an EXISTING connection
                // the pins refuse — an ant-quic-internal establishment
                // or a pre-pin leftover — is refused and closed here,
                // never reported as a cached-dial success the
                // coordination plane can reuse.
                self.enforce_seed_pin_on_answered_id_dial(&node, addr, &peer_id, "cached_peer")
                    .await?;
                self.note_skipped_dial(&node, &peer_id, caller);
                return Ok(addr);
            }
        }

        // #510: x0x's cache can legitimately miss a peer the transport
        // still knows. Entries here are dropped by explicit disconnects
        // and cache maintenance, while ant-quic's internal
        // `successful_candidates` map (fed by
        // `record_bootstrap_direct_connection` on EVERY successful direct
        // connection, and never cleared on teardown) survives them. A
        // cache miss used to abort Phase 2 of `schedule_reconnect`
        // outright — the rebuilt-owner #510 signature: the reconnect
        // silently did nothing and is_connected stayed 0 for the whole
        // barrier window. Fall back to a peer-authenticated dial with NO
        // address hints: `connect_peer_with_addrs` lets the endpoint
        // enrich the dial from its internal cache (and peer directory),
        // and fails cleanly when neither knows the peer.
        let cache = self.bootstrap_cache.as_ref();
        let cached_peer = match cache {
            Some(cache) => cache.get_peer(&peer_id).await,
            None => None,
        };
        let Some(cached_peer) = cached_peer else {
            let (selected_addr, _) = self.connect_peer_with_addrs(peer_id, Vec::new()).await?;
            return Ok(selected_addr);
        };
        // #1112: pin-mismatched addresses are skipped before the dial;
        // mapped-v6 normalized (ant-quic#269). Individual sibling
        // fallback runs when the multi-addr dial fails.
        let candidate_addrs: Vec<SocketAddr> = cached_peer
            .preferred_addresses()
            .into_iter()
            .map(normalize_v4_mapped_addr)
            .filter(|addr| {
                !matches!(
                    seed_pin_gate(*addr, peer_id.0),
                    SeedPinVerdict::Mismatch { .. }
                )
            })
            .collect();
        if !candidate_addrs.is_empty() {
            match self
                .connect_peer_with_addrs(peer_id, candidate_addrs.clone())
                .await
            {
                Ok((selected_addr, connected_peer)) if connected_peer == peer_id => {
                    return Ok(selected_addr);
                }
                Ok((_, connected_peer)) => {
                    warn!(
                        "Cached addresses for peer {:?} resolved to unexpected peer {:?}",
                        peer_id, connected_peer
                    );
                }
                Err(e) => {
                    debug!(
                        "Cached dial to peer {:?} via {} addresses failed: {}",
                        peer_id,
                        candidate_addrs.len(),
                        e
                    );
                }
            }
            if candidate_addrs.len() > 1 {
                for &addr in &candidate_addrs {
                    if let Ok((selected_addr, connected_peer)) =
                        self.connect_peer_with_addrs(peer_id, vec![addr]).await
                    {
                        if connected_peer == peer_id {
                            return Ok(selected_addr);
                        }
                    }
                }
            }
        }

        if let Some(cache) = cache {
            cache.record_failure(&peer_id).await;
        }
        Err(NetworkError::ConnectionFailed(format!(
            "peer {:?} not reachable via {} cached addresses",
            peer_id,
            candidate_addrs.len()
        )))
    }

    /// Connect to a peer by address.
    ///
    /// # Arguments
    ///
    /// * `addr` - Socket address of the peer to connect to.
    ///
    /// # Returns
    ///
    /// Returns the peer's ID on successful connection.
    ///
    /// # Errors
    ///
    /// Returns `NetworkError` if connection fails or node is not initialized.
    #[track_caller]
    pub fn connect_addr(
        &self,
        addr: SocketAddr,
    ) -> impl std::future::Future<Output = NetworkResult<AntPeerId>> + Send + '_ {
        // #484: normalize v4-mapped addresses at the explicit dial boundary.
        Box::pin(
            self.connect_addr_with_origin(
                normalize_v4_mapped_addr(addr),
                DialCaller::here("manual"),
            ),
        )
    }

    /// Dial a configured bootstrap seed address, enforcing
    /// `self.config.pinned_bootstrap_peers` when non-empty (issue #2528).
    pub(crate) async fn connect_bootstrap_addr(
        &self,
        addr: SocketAddr,
    ) -> NetworkResult<AntPeerId> {
        self.connect_addr_with_origin(addr, DialCaller::here("bootstrap"))
            .await
    }

    /// Address-only dial carrying the #292 refusal-log origin (eager-set,
    /// announcement, bootstrap, manual). The peer id is learned only from
    /// the answered handshake, so the suppression gate is the
    /// post-handshake re-check (invariant C): no cache write, no
    /// `PeerConnected`, no plane admission for a suppressed answered id.
    pub(crate) async fn connect_addr_with_origin(
        &self,
        addr: SocketAddr,
        caller: DialCaller,
    ) -> NetworkResult<AntPeerId> {
        let origin = caller.origin;
        // #484 (code review r2 item 3): normalize v4-mapped addresses at
        // the SHARED address-dial boundary — every caller (manual
        // connect_addr, bootstrap dial_bootstrap, auto-connect) routes
        // through here, before cache comparison, logging, dialing, and
        // cache insertion.
        let addr = normalize_v4_mapped_addr(addr);
        // Optional invariant-C skip: if this address already maps to a
        // suppressed cache entry, refuse pre-socket so the handshake
        // cannot write cache success (shared ant-quic BootstrapCache).
        self.dial_gated_cached_addr(addr, origin).await?;
        // #1112 (review round 7): the bounded, expiring backoff — a
        // pinned address whose pin mismatched is not re-socketed until
        // the window expires or a dial matches its pin set again, so NAT
        // traversal assistance and join tiers cannot keep re-probing a
        // rejected seed through the address-dial seam.
        if self.seed_pin_addr_rejected(addr) {
            tracing::warn!(
                target: "x0x::connect",
                origin,
                %addr,
                "dial refused: address is in the seed-pin mismatch backoff (issue #1112)"
            );
            return Err(NetworkError::ConnectionFailed(format!(
                "#1112: seed pin mismatch backoff active for {addr}; dial refused ({origin})"
            )));
        }
        let node = self.require_node().await?;
        if node.quic().is_some() && !dial_allowed(&addr, test_isolation_active()) {
            return Err(NetworkError::ConnectionFailed(format!(
                "test isolation: dial to public address {addr} refused ({origin}); \
                 X0X_TEST_LIVE_MESH=1 allows it"
            )));
        }
        if let Some(peer_id) = self.skip_connected_addr_dial(&node, addr, caller).await? {
            return Ok(peer_id);
        }
        let family = if addr.is_ipv4() { "v4" } else { "v6" };
        tracing::debug!(
            target: "x0x::connect",
            strategy = "direct_addr",
            %addr,
            family,
            "starting direct dial"
        );
        let start = std::time::Instant::now();
        let Some(result) = self.dial_until_teardown(node.connect_addr(addr)).await else {
            return Err(dial_abandoned(origin));
        };
        let dur_ms = start.elapsed().as_millis() as u64;

        match result {
            Ok(peer_conn) => {
                // Issue #292 invariant C: gate the ANSWERED id after the
                // handshake and before any bookkeeping, admission, or event,
                // so a tombstone that landed mid-dial never admits. The
                // close is a plain transport disconnect (invariant F).
                self.dial_gated_answered(&node, &peer_conn.peer_id, origin)
                    .await?;

                // #1112 (review round 4): per-address seed pin, enforced at
                // the shared address-dial boundary BEFORE the cache write,
                // success record, and PeerConnected event — a pinned seed
                // address that answers outside its pin set never reaches
                // any bookkeeping or admission. Every address dial (manual
                // connects, join dials, HyParView bootstrap dials) routes
                // through here.
                match seed_pin_gate(addr, peer_conn.peer_id.0) {
                    SeedPinVerdict::Mismatch { .. } => {
                        return Err(self
                            .refuse_seed_pin_mismatch(&node, addr, &peer_conn.peer_id, origin)
                            .await);
                    }
                    // A MATCH at this address clears THIS address's
                    // rejection (review round 7): the address hosts a
                    // pinned identity again, so the backoff ends at once.
                    // Pair-scoped — a match elsewhere leaves this address's
                    // rejection in force, so no completion order suppresses
                    // a valid connection or erases another address's
                    // rejection.
                    SeedPinVerdict::Match(_) => self.clear_seed_pin_rejection(addr),
                    SeedPinVerdict::Unpinned => {}
                }

                self.enforce_bootstrap_pin_for_dial(addr, &peer_conn.peer_id, origin)
                    .await?;

                let rtt_ms = Self::measured_connection_rtt_ms(
                    &node,
                    &peer_conn.peer_id,
                    peer_conn.traversal_method.is_direct(),
                    dur_ms,
                )
                .await;
                // #1112 (round 11): leave source-session evidence for the
                // frame guard.
                self.note_observed_connection(&node, &peer_conn.peer_id, addr);
                if let Some(ref cache) = self.bootstrap_cache {
                    if peer_conn.traversal_method.is_direct() {
                        merge_peer_addresses_in_cache(
                            cache,
                            peer_conn.peer_id,
                            vec![addr],
                            PeerSource::Connection,
                        )
                        .await;
                    }
                    cache
                        .record_success(&peer_conn.peer_id, rtt_ms.max(1))
                        .await;
                }
                self.note_peer_contact(&node, &peer_conn.peer_id);
                self.emit_event(NetworkEvent::PeerConnected {
                    peer_id: peer_conn.peer_id.0,
                    address: addr,
                });
                self.note_connection_pool_activity(peer_conn.peer_id).await;
                tracing::info!(
                    target: "x0x::connect",
                    strategy = "direct_addr",
                    %addr,
                    family,
                    peer_id_prefix = %hex_prefix(&peer_conn.peer_id.0, 4),
                    dur_ms,
                    outcome = "ok",
                    "direct dial succeeded"
                );
                Ok(peer_conn.peer_id)
            }
            Err(e) => {
                // Record failure for any cached peers at this address so quality
                // scores degrade when a peer becomes unreachable.
                if let Some(ref cache) = self.bootstrap_cache {
                    let all_peers = cache.all_peers().await;
                    for peer in &all_peers {
                        if peer.addresses.contains(&addr) {
                            debug!(
                                "Recording connection failure for peer {:?} at {addr}",
                                peer.peer_id
                            );
                            cache.record_failure(&peer.peer_id).await;
                        }
                    }
                }
                tracing::info!(
                    target: "x0x::connect",
                    strategy = "direct_addr",
                    %addr,
                    family,
                    dur_ms,
                    outcome = "fail",
                    error = %e,
                    "direct dial failed"
                );
                Err(NetworkError::ConnectionFailed(e.to_string()))
            }
        }
    }

    /// The peer already connected directly at `addr`, checked by the same
    /// gates as a peer that has just answered there.
    async fn skip_connected_addr_dial(
        &self,
        node: &LinkNode,
        addr: SocketAddr,
        caller: DialCaller,
    ) -> NetworkResult<Option<AntPeerId>> {
        let existing = node.connected_peers().await.into_iter().find(|conn| {
            // A relayed link reports a path address, not the peer's own.
            conn.traversal_method.is_direct()
                && matches!(conn.remote_addr, TransportAddr::Udp(remote)
                    if normalize_v4_mapped_addr(remote) == addr)
        });
        let Some(existing) = existing else {
            return Ok(None);
        };
        let peer_id = existing.peer_id;
        if !node.is_connected(&peer_id).await {
            return Ok(None);
        }
        self.admit_connected_peer(node, &peer_id, addr, caller)
            .await?;
        Ok(Some(peer_id))
    }

    /// Enforce configured `pinned_bootstrap_peers` for bootstrap dials before
    /// cache writes, `note_peer_contact`, or `PeerConnected`, so an unpinned
    /// bootstrap peer is never persisted or sent our private `network_id`
    /// hello (issue #2528).
    async fn enforce_bootstrap_pin_for_dial(
        &self,
        addr: SocketAddr,
        peer_id: &AntPeerId,
        origin: &str,
    ) -> NetworkResult<()> {
        if origin == "bootstrap"
            && !bootstrap_pin_set_allows(&self.config.pinned_bootstrap_peers, peer_id.0)
        {
            warn!(
                "SECURITY: Bootstrap peer at {} has unexpected ID {:?} — not in pinned set",
                addr, peer_id
            );
            if let Some(cache) = &self.bootstrap_cache {
                cache.remove(peer_id).await;
            }
            let _ = self
                .disconnect_with_reason(peer_id, DisconnectReason::PolicyRejection)
                .await;
            return Err(NetworkError::ConnectionFailed(format!(
                "Bootstrap peer at {addr} has unpinned ID {:?}",
                peer_id
            )));
        }
        Ok(())
    }

    /// Finish a skipped dial. ant-quic can open a connection x0x has not
    /// announced yet, so this still emits `PeerConnected`, as a dial that
    /// reuses the connection did.
    async fn admit_connected_peer(
        &self,
        node: &LinkNode,
        peer_id: &AntPeerId,
        addr: SocketAddr,
        caller: DialCaller,
    ) -> NetworkResult<()> {
        self.dial_gated_answered(node, peer_id, caller.origin)
            .await?;
        self.enforce_seed_pin_on_answered_id_dial(node, addr, peer_id, caller.origin)
            .await?;
        self.enforce_bootstrap_pin_for_dial(addr, peer_id, caller.origin)
            .await?;
        self.note_skipped_dial(node, peer_id, caller);
        self.note_observed_connection(node, peer_id, addr);
        self.emit_event(NetworkEvent::PeerConnected {
            peer_id: peer_id.0,
            address: addr,
        });
        self.note_connection_pool_activity(*peer_id).await;
        Ok(())
    }

    /// The shared refusal for a pinned seed address that answered outside
    /// its pin set (issue #1112, review round 7). Scoped to the
    /// mismatching address/session:
    ///
    /// - records the bounded, expiring backoff entry for the address, with
    ///   the answered identity and the connection generation it arrived on;
    /// - closes the answered connection with a plain transport disconnect
    ///   (the #292 invariant-F tool — never [`Self::disconnect_with_reason`],
    ///   whose `suppress_reconnect` would write a #292 tombstone). The
    ///   rejected path must not stay live as transport coordinator or
    ///   relay assistance: ant-quic's coordinator selection reuses any
    ///   connection to the seed address and never consults x0x's
    ///   rejection set, so the connection itself has to go. The close is
    ///   identity-scoped because that is the only close API; if the same
    ///   identity holds a valid connection at another address, the
    ///   seed/keepalive redial paths re-establish it and the
    ///   session-scoped guards admit it again at once;
    /// - evicts the answered identity's cached capability evidence from
    ///   the shared `BootstrapCache`, so coordinator/relay selection that
    ///   reads the cache (`select_coordinators`) never surfaces it while
    ///   the backoff lives;
    /// - fails the dial.
    async fn refuse_seed_pin_mismatch(
        &self,
        node: &LinkNode,
        addr: SocketAddr,
        answered: &AntPeerId,
        origin: &'static str,
    ) -> NetworkError {
        Self::refuse_seed_pin_mismatch_in(
            node,
            addr,
            answered,
            origin,
            &self.seed_pin_rejections,
            #[cfg(test)]
            &self.test_seed_pin_rejection_ttl,
            self.bootstrap_cache.as_ref(),
        )
        .await
    }

    /// The refusal core over shared handles (#1112 round 23): the dial
    /// seams run it through [`Self::refuse_seed_pin_mismatch`]; the
    /// inbound accept gate calls it directly (its task holds no `&self`).
    async fn refuse_seed_pin_mismatch_in(
        node: &LinkNode,
        addr: SocketAddr,
        answered: &AntPeerId,
        origin: &'static str,
        rejections: &Arc<Mutex<HashMap<SocketAddr, SeedPinRejection>>>,
        #[cfg(test)] test_ttl: &Arc<Mutex<Option<Duration>>>,
        cache: Option<&Arc<ant_quic::BootstrapCache>>,
    ) -> NetworkError {
        // Capture the session before the close removes it — but only when
        // the live session actually sits on the mismatching address
        // (round 8): ant-quic may have reused the identity's existing
        // connection from ANOTHER address as this dial's winner, and that
        // valid session's generation must not be recorded as the rejected
        // one. Without address evidence the entry stays address-scoped
        // (generation `None`), so it can never refuse a session
        // elsewhere.
        let mismatched_addr = normalize_v4_mapped_addr(addr);
        let session_on_mismatched_addr = node
            .session_connection(answered)
            .and_then(|conn| conn.remote_address())
            .is_some_and(|remote| normalize_v4_mapped_addr(remote) == mismatched_addr);
        let generation = if session_on_mismatched_addr {
            node.current_connection_generation(answered)
        } else {
            None
        };
        let ttl = {
            #[cfg(test)]
            {
                test_ttl
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .unwrap_or(SEED_PIN_REJECTION_TTL)
            }
            #[cfg(not(test))]
            {
                SEED_PIN_REJECTION_TTL
            }
        };
        let expires_at = Instant::now() + ttl;
        rejections
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(
                mismatched_addr,
                SeedPinRejection {
                    addr: mismatched_addr,
                    answered: answered.0,
                    generation,
                    expires_at,
                },
            );
        tracing::warn!(
            target: "x0x::connect",
            origin,
            %addr,
            answered = %hex_prefix(&answered.0, 8),
            "seed pin mismatch: closing the answered connection and refusing the dial (issue #1112)"
        );
        if let Err(e) = node.disconnect(answered).await {
            tracing::debug!(
                target: "x0x::connect",
                origin,
                %addr,
                peer_id_prefix = %hex_prefix(&answered.0, 4),
                error = %e,
                "close of pin-mismatched dial failed"
            );
        }
        if let Some(cache) = cache {
            cache.remove(answered).await;
        }
        NetworkError::ConnectionFailed(format!(
            "#1112: seed pin mismatch at {addr}; dial refused ({origin})"
        ))
    }

    /// #1112 (round 22, Codex P2: id dials answered outside the address
    /// seam): the pin pair verdict for an ANSWERED id dial, run on the
    /// connection's own remote address. Id dials (`connect_peer`,
    /// `connect_peer_with_addrs`, and the cached dial's fallback, which
    /// lets ant-quic enrich the address internally) never pass the
    /// address-dial seam, so a pinned seed address that answers outside
    /// its pin set must be refused HERE, before any bookkeeping, event,
    /// or transport-assistance reuse of the connection: entry recorded,
    /// answered connection closed, cache row evicted, dial failed.
    /// Ant-quic-INTERNAL coordinator dials (no x0x hook) stay the
    /// fenced residual. A MATCH clears this address's rejection,
    /// pair-scoped, like the seam.
    async fn enforce_seed_pin_on_answered_id_dial(
        &self,
        node: &LinkNode,
        addr: SocketAddr,
        answered: &AntPeerId,
        origin: &'static str,
    ) -> NetworkResult<()> {
        match seed_pin_gate(addr, answered.0) {
            SeedPinVerdict::Mismatch { .. } => Err(self
                .refuse_seed_pin_mismatch(node, addr, answered, origin)
                .await),
            SeedPinVerdict::Match(_) => {
                self.clear_seed_pin_rejection(addr);
                Ok(())
            }
            SeedPinVerdict::Unpinned => Ok(()),
        }
    }

    /// Connect to a specific peer by ID.
    ///
    /// # Arguments
    ///
    /// * `peer_id` - The peer's ID.
    ///
    /// # Returns
    ///
    /// Returns the peer's address on successful connection.
    ///
    /// # Errors
    ///
    /// Returns `NetworkError` if connection fails.
    #[track_caller]
    pub fn connect_peer(
        &self,
        peer_id: AntPeerId,
    ) -> impl std::future::Future<Output = NetworkResult<(SocketAddr, AntPeerId)>> + Send + '_ {
        let caller = DialCaller::here("peer");
        async move {
            self.connect_peer_coalesced(peer_id, Vec::new(), false, caller)
                .await
                .map(|(addr, peer, _)| (addr, peer))
        }
    }

    /// Connect to a specific peer by ID using explicit address hints.
    ///
    /// This lets the transport combine peer-authenticated dialing with caller-
    /// supplied address candidates, which is important when higher layers know
    /// candidate addresses (for example from imported agent cards) but ant-quic
    /// has not yet learned them itself.
    #[track_caller]
    pub fn connect_peer_with_addrs(
        &self,
        peer_id: AntPeerId,
        addrs: Vec<SocketAddr>,
    ) -> impl std::future::Future<Output = NetworkResult<(SocketAddr, AntPeerId)>> + Send + '_ {
        let dial = self.connect_peer_with_addrs_with_method(peer_id, addrs, false);
        async move { dial.await.map(|(addr, peer, _)| (addr, peer)) }
    }

    #[track_caller]
    pub(crate) fn connect_peer_with_addrs_with_method(
        &self,
        peer_id: AntPeerId,
        addrs: Vec<SocketAddr>,
        direct_only: bool,
    ) -> impl std::future::Future<
        Output = NetworkResult<(SocketAddr, AntPeerId, ant_quic::TraversalMethod)>,
    > + Send
           + '_ {
        let caller = DialCaller::here(if direct_only {
            "peer_direct_only"
        } else {
            "peer_with_addrs"
        });
        self.connect_peer_coalesced(peer_id, addrs, direct_only, caller)
    }

    async fn connect_peer_coalesced(
        &self,
        peer_id: AntPeerId,
        addrs: Vec<SocketAddr>,
        direct_only: bool,
        caller: DialCaller,
    ) -> NetworkResult<(SocketAddr, AntPeerId, ant_quic::TraversalMethod)> {
        let strategy = caller.origin;
        self.dial_gated(&peer_id, strategy).await?;
        {
            let node = self.require_node().await?;
            let existing = self
                .existing_connection(&node, &peer_id)
                .await
                .filter(|(_, method)| link_satisfies(direct_only, *method));
            if let Some((addr, method)) = existing {
                self.admit_connected_peer(&node, &peer_id, addr, caller)
                    .await?;
                return Ok((addr, peer_id, method));
            }
        }
        let mut normalized_addrs = Vec::with_capacity(addrs.len());
        for raw in addrs {
            let addr = normalize_v4_mapped_addr(raw);
            if !normalized_addrs.contains(&addr) {
                normalized_addrs.push(addr);
            }
        }

        let mut retried_after_narrower = false;
        loop {
            let node = self.require_node().await?;
            let (flight, mut result_rx, is_follower) = {
                let mut table = self
                    .in_flight_peer_dials
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if table.shutting_down || self.shutdown_state.started.load(Ordering::Acquire) {
                    return Err(dial_abandoned(strategy));
                }
                if let Some(existing) = table.active.get(&peer_id) {
                    existing.waiters.fetch_add(1, Ordering::AcqRel);
                    (Arc::clone(existing), existing.result_rx.clone(), true)
                } else {
                    let id = table.next_id;
                    table.next_id = table.next_id.wrapping_add(1);
                    let (result_tx, result_rx) = tokio::sync::watch::channel(None);
                    let flight = Arc::new(InFlightPeerDial {
                        direct_only,
                        addrs: normalized_addrs.clone(),
                        result_rx: result_rx.clone(),
                        cancel: tokio_util::sync::CancellationToken::new(),
                        waiters: std::sync::atomic::AtomicUsize::new(1),
                        longest_wait_ms: AtomicU64::new(0),
                    });
                    table.active.insert(peer_id, Arc::clone(&flight));

                    let this = self.clone();
                    let flight_for_task = Arc::clone(&flight);
                    let task_addrs = normalized_addrs.clone();
                    let handle = tokio::spawn(async move {
                        let outcome = this
                            .run_coalesced_peer_dial(
                                node,
                                peer_id,
                                task_addrs,
                                direct_only,
                                strategy,
                                &flight_for_task,
                            )
                            .await;
                        let mut table = this
                            .in_flight_peer_dials
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if table
                            .active
                            .get(&peer_id)
                            .is_some_and(|cur| Arc::ptr_eq(cur, &flight_for_task))
                        {
                            table.active.remove(&peer_id);
                        }
                        table.tasks.remove(&id);
                        drop(table);
                        let _ = result_tx.send(Some(outcome));
                    });
                    table.tasks.insert(id, handle);
                    (flight, result_rx, false)
                }
            };

            let waiter_guard = PeerDialWaiterGuard {
                table: Arc::clone(&self.in_flight_peer_dials),
                peer_id,
                flight: Arc::clone(&flight),
                joined: tokio::time::Instant::now(),
            };

            let outcome = tokio::select! {
                biased;
                () = self.shutdown_state.teardown.cancelled() => {
                    return Err(dial_abandoned(strategy));
                }
                changed = result_rx.wait_for(Option::is_some) => match changed {
                    Ok(value) => value
                        .clone()
                        .unwrap_or_else(|| Err(CoalescedDialError::from_network_error(dial_abandoned(strategy)))),
                    Err(_) => {
                        return Err(dial_abandoned(strategy));
                    }
                }
            };

            drop(waiter_guard);

            match outcome {
                Ok((addr, connected_peer, method)) => {
                    if is_follower {
                        self.dial_gated(&connected_peer, strategy).await?;
                    }
                    if !link_satisfies(direct_only, method) {
                        // Joined a dial that was allowed to use a relay.
                        if is_follower && !flight.direct_only && !retried_after_narrower {
                            retried_after_narrower = true;
                            continue;
                        }
                        return Err(NetworkError::ConnectionFailed(format!(
                            "direct dial of peer {} found only a relayed connection",
                            hex_prefix(&peer_id.0, 4)
                        )));
                    }
                    return Ok((addr, connected_peer, method));
                }
                Err(err) => {
                    let flight_was_narrower = is_follower
                        && ((flight.direct_only && !direct_only)
                            || normalized_addrs
                                .iter()
                                .any(|addr| !flight.addrs.contains(addr)));
                    if flight_was_narrower
                        && !retried_after_narrower
                        && !self.shutdown_state.started.load(Ordering::Acquire)
                    {
                        retried_after_narrower = true;
                        self.dial_gated(&peer_id, strategy).await?;
                        continue;
                    }
                    return Err(err.into_network_error());
                }
            }
        }
    }

    async fn run_coalesced_peer_dial(
        &self,
        node: LinkNode,
        peer_id: AntPeerId,
        addrs: Vec<SocketAddr>,
        direct_only: bool,
        strategy: &'static str,
        flight: &InFlightPeerDial,
    ) -> CoalescedDialOutput {
        let v4_count = addrs.iter().filter(|a| a.is_ipv4()).count();
        let v6_count = addrs.len() - v4_count;
        tracing::debug!(
            target: "x0x::connect",
            strategy,
            peer_id_prefix = %hex_prefix(&peer_id.0, 4),
            addr_count = addrs.len(),
            v4_count,
            v6_count,
        );
        let pre_dial_connected: std::collections::HashSet<AntPeerId> = node
            .connected_peers()
            .await
            .into_iter()
            .map(|conn| conn.peer_id)
            .collect();

        let start = tokio::time::Instant::now();
        let Some(peer_conn_res) = (tokio::select! {
            biased;
            () = self.shutdown_state.teardown.cancelled() => None,
            () = flight.cancel.cancelled() => None,
            res = async {
                #[cfg(test)]
                {
                    self.peer_dial_executions_for_test
                        .fetch_add(1, Ordering::AcqRel);
                    let pause = self
                        .peer_dial_pause_for_test
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .remove(&peer_id);
                    if let Some((reached, resume)) = pause {
                        let _ = reached.send(());
                        let _ = resume.await;
                    }
                }
                if direct_only {
                    self.dial_peer_direct_only(&node, peer_id, addrs).await
                } else {
                    self.dial_peer_with_fallback_addrs(&node, peer_id, addrs)
                        .await
                }
            } => Some(res),
        }) else {
            // Callers bound their dials, so a blackholed peer usually ends
            // here and not in a dial error.
            let longest_wait =
                Duration::from_millis(flight.longest_wait_ms.load(Ordering::Acquire));
            if longest_wait >= ABANDONED_DIAL_COUNTS_AFTER
                && !self.shutdown_state.teardown.is_cancelled()
            {
                self.note_dial_failure(&node, &peer_id).await;
            }
            return Err(CoalescedDialError::from_network_error(dial_abandoned(
                strategy,
            )));
        };
        let dur_ms = start.elapsed().as_millis() as u64;

        let peer_conn = match peer_conn_res {
            Ok(pc) => pc,
            Err(e) => {
                tracing::info!(
                    target: "x0x::connect",
                    strategy,
                    peer_id_prefix = %hex_prefix(&peer_id.0, 4),
                    dur_ms,
                    outcome = "fail",
                    error = %e,
                    "peer-authenticated dial failed"
                );
                self.note_dial_failure(&node, &peer_id).await;
                return Err(CoalescedDialError::ConnectionFailed(e.to_string()));
            }
        };

        let addr = match peer_conn.remote_addr {
            TransportAddr::Udp(socket_addr) => socket_addr,
            _ => {
                tracing::warn!(
                    target: "x0x::connect",
                    strategy,
                    peer_id_prefix = %crate::logging::LogTransportPeerId::from(&peer_id),
                    dur_ms,
                    "connected but transport type unsupported"
                );
                return Err(CoalescedDialError::ConnectionFailed(
                    "Unsupported transport type".to_string(),
                ));
            }
        };

        self.dial_gated_answered(&node, &peer_conn.peer_id, strategy)
            .await
            .map_err(CoalescedDialError::from_network_error)?;

        if peer_conn.peer_id != peer_id {
            let was_pre_existing = pre_dial_connected.contains(&peer_conn.peer_id);
            tracing::warn!(
                target: "x0x::connect",
                strategy,
                requested_prefix = %hex_prefix(&peer_id.0, 4),
                actual_prefix = %hex_prefix(&peer_conn.peer_id.0, 4),
                %addr,
                dur_ms,
                was_pre_existing,
                "identity mismatch: skipping bookkeeping"
            );
            if !was_pre_existing {
                let _ = node.disconnect(&peer_conn.peer_id).await;
            }
            if let Some(ref cache) = self.bootstrap_cache {
                cache.record_failure(&peer_id).await;
            }
            self.note_dial_failure(&node, &peer_id).await;
            return Err(CoalescedDialError::ConnectionFailed(format!(
                "identity mismatch: expected {:?} but {:?} answered at {}",
                peer_id, peer_conn.peer_id, addr,
            )));
        }

        let family = if addr.is_ipv4() { "v4" } else { "v6" };
        let rtt_ms = Self::measured_connection_rtt_ms(
            &node,
            &peer_conn.peer_id,
            peer_conn.traversal_method.is_direct(),
            dur_ms,
        )
        .await;
        self.enforce_seed_pin_on_answered_id_dial(&node, addr, &peer_conn.peer_id, strategy)
            .await
            .map_err(CoalescedDialError::from_network_error)?;
        self.note_observed_connection(&node, &peer_conn.peer_id, addr);
        if let Some(ref cache) = self.bootstrap_cache {
            if peer_conn.traversal_method.is_direct() {
                merge_peer_addresses_in_cache(
                    cache,
                    peer_conn.peer_id,
                    vec![addr],
                    PeerSource::Connection,
                )
                .await;
            }
            cache
                .record_success(&peer_conn.peer_id, rtt_ms.max(1))
                .await;
        }

        self.note_peer_contact(&node, &peer_conn.peer_id);
        self.emit_event(NetworkEvent::PeerConnected {
            peer_id: peer_conn.peer_id.0,
            address: addr,
        });
        self.note_connection_pool_activity(peer_conn.peer_id).await;

        tracing::info!(
            target: "x0x::connect",
            strategy,
            peer_id_prefix = %hex_prefix(&peer_id.0, 4),
            verified_prefix = %hex_prefix(&peer_conn.peer_id.0, 4),
            selected_addr = %addr,
            family,
            dur_ms,
            outcome = "ok",
            "peer-authenticated dial succeeded"
        );

        Ok((addr, peer_conn.peer_id, peer_conn.traversal_method))
    }

    async fn dial_peer_direct_only(
        &self,
        node: &LinkNode,
        peer_id: AntPeerId,
        addrs: Vec<SocketAddr>,
    ) -> Result<ant_quic::PeerConnection, ant_quic::NodeError> {
        let Some(quic) = node.quic() else {
            return node.connect_peer_with_addrs(peer_id, addrs).await;
        };
        let addrs = without_isolated_addrs(addrs, test_isolation_active());
        if quic.is_connected(&peer_id).await {
            if let Some(existing) = quic
                .connected_peers()
                .await
                .into_iter()
                .find(|conn| conn.peer_id == peer_id)
                .filter(|conn| link_satisfies(true, conn.traversal_method))
            {
                return Ok(existing);
            }
        }
        let mut candidates = Vec::new();
        for raw in addrs {
            let addr = normalize_v4_mapped_addr(raw);
            if matches!(
                seed_pin_gate(addr, peer_id.0),
                SeedPinVerdict::Mismatch { .. }
            ) {
                continue;
            }
            if !candidates.contains(&addr) {
                candidates.push(addr);
            }
        }
        if candidates.is_empty() {
            return Err(ant_quic::NodeError::Connection(
                "no direct candidate addresses".to_string(),
            ));
        }
        quic.inner_endpoint()
            .connect_dual_stack(&candidates, Some(peer_id))
            .await
            .map_err(ant_quic::NodeError::Endpoint)
    }

    async fn measured_connection_rtt_ms(
        node: &LinkNode,
        peer_id: &AntPeerId,
        is_direct: bool,
        dial_dur_ms: u64,
    ) -> u32 {
        const MAX_RECORDED_RTT_MS: u32 = 1_000;
        if let Some(quic) = node.quic() {
            if let Some(rtt) = quic
                .inner_endpoint()
                .connection_metrics(peer_id)
                .await
                .and_then(|m| m.rtt)
            {
                let ms = u32::try_from(rtt.as_millis()).unwrap_or(MAX_RECORDED_RTT_MS);
                return ms.clamp(1, MAX_RECORDED_RTT_MS);
            }
        }
        if is_direct {
            u32::try_from(dial_dur_ms)
                .unwrap_or(MAX_RECORDED_RTT_MS)
                .clamp(1, MAX_RECORDED_RTT_MS)
        } else {
            200
        }
    }

    async fn dial_peer_with_fallback_addrs(
        &self,
        node: &LinkNode,
        peer_id: AntPeerId,
        addrs: Vec<SocketAddr>,
    ) -> Result<ant_quic::PeerConnection, ant_quic::NodeError> {
        let Some(quic) = node.quic() else {
            return if addrs.is_empty() {
                node.connect_peer(peer_id).await
            } else {
                node.connect_peer_with_addrs(peer_id, addrs).await
            };
        };
        let addrs = without_isolated_addrs(addrs, test_isolation_active());
        let connected = quic.connected_peers().await;
        if quic.is_connected(&peer_id).await {
            if let Some(existing) = connected.iter().find(|conn| conn.peer_id == peer_id) {
                return Ok(existing.clone());
            }
        }
        let mut other_relay_ips: std::collections::HashSet<std::net::IpAddr> =
            std::collections::HashSet::new();
        let mut other_exact_addrs: std::collections::HashSet<SocketAddr> =
            std::collections::HashSet::new();
        for conn in connected
            .iter()
            .filter(|conn| conn.peer_id != peer_id && conn.traversal_method.is_direct())
        {
            if let TransportAddr::Udp(raw) = conn.remote_addr {
                let addr = normalize_v4_mapped_addr(raw);
                other_exact_addrs.insert(addr);
                if !addr.ip().is_loopback() {
                    // `supports_coordination` is excluded: it can come from an
                    // unauthenticated gossip `reachable_via` claim, which must
                    // not mark an ordinary same-NAT peer's IP as a relay IP.
                    let is_known_relay = self
                        .config
                        .bootstrap_nodes
                        .iter()
                        .any(|b| normalize_v4_mapped_addr(*b).ip() == addr.ip())
                        || match self.bootstrap_cache {
                            Some(ref cache) => cache
                                .get_peer(&conn.peer_id)
                                .await
                                .is_some_and(|cached| cached.capabilities.supports_relay),
                            None => false,
                        };
                    if is_known_relay {
                        other_relay_ips.insert(addr.ip());
                    }
                }
            }
        }

        let mut cached = Vec::new();
        if let Some(ref cache) = self.bootstrap_cache {
            if let Some(entry) = cache.get_peer(&peer_id).await {
                cached.extend(entry.preferred_addresses().into_iter().filter(|raw| {
                    !matches!(
                        seed_pin_gate(normalize_v4_mapped_addr(*raw), peer_id.0),
                        SeedPinVerdict::Mismatch { .. }
                    )
                }));
            }
        }
        let candidates =
            fallback_dial_candidates(&addrs, &cached, &other_exact_addrs, &other_relay_ips);

        if !candidates.is_empty() {
            // Skip ant-quic's 30 s direct-only pre-pass:
            // connect_with_fallback_candidates races up to 8 ranked direct
            // candidates via Happy Eyeballs (verifying PeerId) while keeping
            // the direct race alive across multi-coordinator hole-punch and
            // dual-stack MASQUE relay.
            return quic
                .inner_endpoint()
                .connect_with_fallback_candidates(candidates, None, Some(peer_id))
                .await
                .map(|(conn, _)| conn)
                .map_err(ant_quic::NodeError::Endpoint);
        }
        quic.connect_peer(peer_id).await
    }

    /// Merge externally discovered peer hints into ant-quic's transport view.
    pub async fn upsert_peer_hints(
        &self,
        peer_id: AntPeerId,
        addrs: Vec<SocketAddr>,
        capabilities: Option<PeerCapabilities>,
    ) -> NetworkResult<()> {
        let node = self.require_node().await?;
        node.upsert_peer_hints(peer_id, addrs, capabilities).await;
        Ok(())
    }

    /// Disconnect from a peer.
    ///
    /// Defaults to [`DisconnectReason::Transport`] semantics: the caller
    /// treats this as a transient drop that may be recovered (send-path zombie
    /// teardown, or a test simulating a remote restart). Such a disconnect
    /// remains reconnect-eligible.
    ///
    /// Callers that must suppress proactive redial — security rejection,
    /// capacity eviction, revocation, explicit admin teardown — use
    /// [`Self::disconnect_with_reason`] with the appropriate
    /// [`DisconnectReason`].
    ///
    /// # Arguments
    ///
    /// * `peer_id` - The peer's ID.
    ///
    /// # Errors
    ///
    /// Returns `NetworkError` if disconnection fails.
    pub async fn disconnect(&self, peer_id: &AntPeerId) -> NetworkResult<()> {
        self.disconnect_with_reason(peer_id, DisconnectReason::Transport)
            .await
    }

    /// Disconnect from a peer carrying a structured [`DisconnectReason`].
    ///
    /// For any non-transport reason this records a suppression tombstone
    /// *before* closing the connection, so that both the `NetworkEvent`
    /// listener (which receives [`NetworkEvent::PeerDisconnected`] with the
    /// reason) and the ant-quic peer-lifecycle `Closed` watcher (which
    /// receives only a string reason) observe the suppression regardless of
    /// event ordering. This closes the hole where a policy-rejected or
    /// evicted peer was immediately redialed.
    ///
    /// # Errors
    ///
    /// Returns `NetworkError` if the underlying node is unavailable or the
    /// transport disconnect fails.
    pub async fn disconnect_with_reason(
        &self,
        peer_id: &AntPeerId,
        reason: DisconnectReason,
    ) -> NetworkResult<()> {
        self.record_disconnect_reason(peer_id.0, reason);
        self.suppress_reconnect(peer_id.0, reason);

        let node = self.require_node().await?;
        node.disconnect(peer_id)
            .await
            .map_err(|e| NetworkError::ConnectionFailed(e.to_string()))?;

        self.emit_event(NetworkEvent::PeerDisconnected {
            peer_id: peer_id.0,
            reason,
        });
        self.connection_pool.record_disconnected(peer_id);

        Ok(())
    }

    /// Close a transient connection opened solely by the background feeler
    /// probe.
    ///
    /// Unlike [`Self::disconnect_with_reason`] with `PoolEviction` or `Admin`,
    /// this writes **no** reconnect-suppression tombstone — so immediate demand
    /// dials, inbound connections, gossip frames, and auto-connect continue to
    /// work uninterrupted — while still marking the close so the disconnect
    /// watchers do not immediately schedule a proactive redial.
    pub(crate) async fn disconnect_feeler_probe(&self, peer_id: &AntPeerId) -> NetworkResult<()> {
        {
            let mut map = self
                .feeler_probe_closes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let now = Instant::now();
            map.retain(|_, when| now.duration_since(*when) < FEELER_CLOSE_WINDOW);
            map.insert(peer_id.0, now);
        }

        let node = self.require_node().await?;
        let res = node
            .disconnect(peer_id)
            .await
            .map_err(|e| NetworkError::ConnectionFailed(e.to_string()));
        self.connection_pool.record_disconnected(peer_id);
        res
    }

    /// Returns `true` while a recent [`Self::disconnect_feeler_probe`] marker
    /// for `peer_id` is still active.
    ///
    /// Non-consuming so both the lifecycle `Closed` watcher and the raw
    /// `P2pEvent::PeerDisconnected` watcher suppress proactive redial for the
    /// same feeler close; cleared on reconnect or window expiry.
    pub(crate) fn is_feeler_probe_close(&self, peer_id: [u8; 32]) -> bool {
        let mut map = self
            .feeler_probe_closes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        map.retain(|_, when| now.duration_since(*when) < FEELER_CLOSE_WINDOW);
        map.contains_key(&peer_id)
    }

    pub(crate) fn clear_feeler_probe_close(&self, peer_id: [u8; 32]) {
        self.feeler_probe_closes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&peer_id);
    }

    /// Close a bootstrap seed link this node no longer needs (#2892).
    ///
    /// Writes no reconnect-suppression tombstone, so a node that loses its
    /// other peers can dial the seed again at once. It does block `addrs` as
    /// ant-quic bootstrap nodes: ant-quic picks hole-punch coordinators from
    /// its known peers (the seeds) and dials one that is not connected, which
    /// reopened a shed link within seconds. The block leaves direct dials to
    /// the seed alone.
    pub(crate) async fn shed_seed_link(
        &self,
        peer_id: &AntPeerId,
        addrs: &[SocketAddr],
    ) -> NetworkResult<()> {
        let node = self.require_node().await?;
        // Marked before the close so both disconnect watchers see it.
        let earlier = {
            let mut shed = self.lock_shed_seed_links();
            let earlier = shed.get(&peer_id.0).cloned();
            let mut blocked = earlier.clone().unwrap_or_default();
            for addr in addrs {
                if !blocked.contains(addr) {
                    blocked.push(*addr);
                }
            }
            shed.insert(peer_id.0, blocked);
            earlier
        };
        if let Some(quic) = node.quic() {
            for addr in addrs {
                quic.block_bootstrap_node(*addr, None);
            }
        }
        if let Err(e) = node.disconnect(peer_id).await {
            let kept = earlier.as_deref().unwrap_or_default();
            if let Some(quic) = node.quic() {
                for addr in addrs.iter().filter(|addr| !kept.contains(addr)) {
                    quic.unblock_bootstrap_node(*addr);
                }
            }
            let mut shed = self.lock_shed_seed_links();
            match earlier {
                Some(kept) => shed.insert(peer_id.0, kept),
                None => shed.remove(&peer_id.0),
            };
            return Err(NetworkError::ConnectionFailed(e.to_string()));
        }
        self.emit_event(NetworkEvent::PeerDisconnected {
            peer_id: peer_id.0,
            reason: DisconnectReason::PoolEviction,
        });
        self.connection_pool.record_disconnected(peer_id);
        Ok(())
    }

    /// Whether this node holds a compiled-in seed identity (#1112).
    pub(crate) fn is_pinned_seed(&self) -> bool {
        let own = self.peer_id().0;
        dial_pin_table()
            .iter()
            .any(|pin| pin.expected_peer_ids.iter().any(|id| **id == own))
    }

    /// Whether background redials of `peer_id` are off because its seed link
    /// was shed and the node has stayed healthy since, or because the peer is
    /// in dead-peer backoff (#2595).
    ///
    /// Only background redialers ask this: the lifecycle `Closed` watchers and
    /// the announcement auto-connect.
    pub(crate) fn is_seed_link_shed(&self, peer_id: [u8; 32]) -> bool {
        self.lock_shed_seed_links().contains_key(&peer_id)
            || self.background_redial_hold(&peer_id).is_some()
    }

    /// Time left before a background redial of this unreachable peer.
    fn dead_peer_hold(&self, peer_id: &[u8; 32]) -> Option<Duration> {
        self.dead_peer_backoff
            .hold(peer_id, crate::dm::now_unix_ms())
    }

    /// The dead-peer hold that applies to a background redial right now. A node
    /// with no connection at all may still try every peer it knows.
    fn background_redial_hold(&self, peer_id: &[u8; 32]) -> Option<Duration> {
        let hold = self.dead_peer_hold(peer_id)?;
        (!self.is_isolated()).then_some(hold)
    }

    /// Whether this node has no live connection. Synchronous because the
    /// reconnect hooks are. It asks the transport about each linked peer: the
    /// `Closed` watchers can run before our own watcher sees the same event,
    /// so a count kept from events would still include the link just lost.
    pub(crate) fn is_isolated(&self) -> bool {
        // The node slot is only written at shutdown, when nothing may dial.
        let Ok(node) = self.node.try_read() else {
            return false;
        };
        node.as_ref().is_some_and(|node| {
            !self
                .linked_peers
                .has_any_live(|peer| node.current_connection_generation(peer).is_some())
        })
    }

    /// Refuse a background redial while the peer is in dead-peer backoff.
    async fn refuse_if_held(&self, peer_id: &AntPeerId, caller: DialCaller) -> NetworkResult<()> {
        let Some(hold) = self.background_redial_hold(&peer_id.0) else {
            return Ok(());
        };
        if self.is_connected(peer_id).await {
            return Ok(());
        }
        Err(dead_peer_refusal(peer_id, hold, caller))
    }

    async fn note_dial_failure(&self, node: &LinkNode, peer_id: &AntPeerId) {
        let connected = node.connected_peers().await;
        // The peer can connect to us while our own dial to it fails.
        if node.is_connected(peer_id).await {
            return;
        }
        let isolated = !connected
            .iter()
            .any(|conn| node.current_connection_generation(&conn.peer_id).is_some());
        if self.dead_peer_backoff.record_failure(
            peer_id.0,
            crate::dm::now_unix_ms(),
            isolated,
            rand::random::<f64>(),
        ) {
            // Awaited so that a shutdown right after the dial keeps the record.
            self.dead_peer_backoff.save().await;
        }
    }

    /// Dials skipped because the peer was already connected, keyed by
    /// `origin@file:line` of the caller. Process lifetime.
    #[cfg(test)]
    pub(crate) fn connected_dial_skips(&self) -> BTreeMap<String, u64> {
        self.connected_dial_guard.snapshot()
    }

    /// Whether `peer_id` has a live transport connection and what kind of
    /// address it carries. Distinguishing non-UDP from disconnected closes
    /// the race where a freshly established UDP connection bypasses pin
    /// enforcement.
    async fn existing_connection_state(
        &self,
        node: &LinkNode,
        peer_id: &AntPeerId,
    ) -> Option<ExistingConnection> {
        if !node.is_connected(peer_id).await {
            return None;
        }
        let existing = node
            .connected_peers()
            .await
            .into_iter()
            .find(|conn| conn.peer_id == *peer_id)?;
        match existing.remote_addr {
            TransportAddr::Udp(addr) => {
                Some(ExistingConnection::Udp(addr, existing.traversal_method))
            }
            _ => Some(ExistingConnection::NonUdp),
        }
    }

    /// The live connection to `peer_id`, if a dial to it would be redundant.
    /// `LinkNode::is_connected` needs both the peer table entry and a live
    /// transport connection, so a zombie entry does not block a redial.
    ///
    /// The caller runs the admission and pin gates on it, and only then
    /// [`Self::note_skipped_dial`].
    async fn existing_connection(
        &self,
        node: &LinkNode,
        peer_id: &AntPeerId,
    ) -> Option<(SocketAddr, ant_quic::TraversalMethod)> {
        match self.existing_connection_state(node, peer_id).await {
            Some(ExistingConnection::Udp(addr, method)) => Some((addr, method)),
            _ => None,
        }
    }

    /// Record a dial that an admitted live connection made redundant.
    fn note_skipped_dial(&self, node: &LinkNode, peer_id: &AntPeerId, caller: DialCaller) {
        self.connected_dial_guard.record_skip(&peer_id.0, caller);
        self.note_peer_contact(node, peer_id);
    }

    fn note_peer_contact(&self, node: &LinkNode, peer_id: &AntPeerId) {
        self.linked_peers.insert_live(*peer_id, |p| {
            node.current_connection_generation(p).is_some()
        });
        note_peer_contact(&self.dead_peer_backoff, &peer_id.0);
    }

    /// Lift the ant-quic block on a shed seed that is connected again, so the
    /// link it keeps can still serve as a hole-punch coordinator. The seed
    /// stays marked shed, so background redials stay off if the link drops.
    pub(crate) async fn unblock_reconnected_seed(&self, peer_id: &AntPeerId) {
        let addrs = match self.lock_shed_seed_links().get_mut(&peer_id.0) {
            Some(addrs) if !addrs.is_empty() => std::mem::take(addrs),
            _ => return,
        };
        let Some(node) = self.node.read().await.as_ref().cloned() else {
            return;
        };
        if let Some(quic) = node.quic() {
            for addr in addrs {
                quic.unblock_bootstrap_node(addr);
            }
        }
    }

    /// Allow background redials and ant-quic coordinator selection for one
    /// previously shed seed again (for example, when its host's `:443` link
    /// dies after its duplicate `:5483` link was shed).
    pub(crate) async fn clear_shed_seed_link(&self, peer_id: &AntPeerId) {
        let Some(addrs) = self.lock_shed_seed_links().remove(&peer_id.0) else {
            return;
        };
        if addrs.is_empty() {
            return;
        }
        let Some(node) = self.node.read().await.as_ref().cloned() else {
            return;
        };
        if let Some(quic) = node.quic() {
            for addr in addrs {
                quic.unblock_bootstrap_node(addr);
            }
        }
    }

    /// Allow background redials of shed seeds again, ant-quic's included.
    pub(crate) async fn clear_shed_seed_links(&self) {
        let shed = std::mem::take(&mut *self.lock_shed_seed_links());
        if shed.is_empty() {
            return;
        }
        let Some(node) = self.node.read().await.as_ref().cloned() else {
            return;
        };
        if let Some(quic) = node.quic() {
            for addr in shed.values().flatten() {
                quic.unblock_bootstrap_node(*addr);
            }
        }
    }

    #[cfg(test)]
    pub(crate) async fn is_bootstrap_addr_blocked(&self, addr: SocketAddr) -> bool {
        self.node
            .read()
            .await
            .as_ref()
            .and_then(LinkNode::quic)
            .is_some_and(|quic| quic.is_bootstrap_node_blocked(addr))
    }

    fn lock_shed_seed_links(
        &self,
    ) -> std::sync::MutexGuard<'_, HashMap<[u8; 32], Vec<SocketAddr>>> {
        self.shed_seed_links
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn record_seed_links(&self, snapshot: crate::seed_links::SeedLinksSnapshot) {
        *self
            .seed_links
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(snapshot);
    }

    /// The seed links the last shedding check saw, and why each stays open.
    /// `None` before the first check, or when no seeds are configured.
    pub(crate) fn seed_links(&self) -> Option<crate::seed_links::SeedLinksSnapshot> {
        self.seed_links
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Whether the live connection to `peer_id` carries a MASQUE relay
    /// session. ant-quic pins such a connection to a physical socket slot
    /// (ADR-021) and never unpins it, so this can only over-report.
    pub(crate) async fn carries_relay_session(&self, peer_id: &AntPeerId) -> bool {
        let Some(node) = self.node.read().await.as_ref().cloned() else {
            return false;
        };
        node.quic()
            .and_then(|quic| {
                quic.inner_endpoint()
                    .get_quic_connection(peer_id)
                    .ok()
                    .flatten()
            })
            .is_some_and(|connection| connection.is_pinned_to_physical_slot())
    }

    /// Record a reconnect-suppression tombstone for `peer_id`.
    ///
    /// Idempotent: re-recording refreshes `set_at`. A no-op for
    /// [`DisconnectReason::Transport`] (transport closes are reconnect-
    /// eligible by definition and never tombstoned).
    fn suppress_reconnect(&self, peer_id: [u8; 32], reason: DisconnectReason) {
        if reason.reconnect_eligible() {
            return;
        }
        self.record_disconnect_reason(peer_id, reason);
        if let Ok(mut map) = self.reconnect_suppressions.lock() {
            map.insert(
                peer_id,
                ReconnectSuppression {
                    reason,
                    set_at: Instant::now(),
                },
            );
        }
    }

    pub(crate) fn last_disconnect_reason(&self, peer_id: [u8; 32]) -> Option<DisconnectReason> {
        self.last_disconnect_reasons
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&peer_id)
            .copied()
    }

    pub(crate) fn record_disconnect_reason(&self, peer_id: [u8; 32], reason: DisconnectReason) {
        self.last_disconnect_reasons
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(peer_id, reason);
    }

    pub(crate) fn record_transport_disconnect_if_clear(&self, peer_id: [u8; 32]) {
        let mut map = self
            .last_disconnect_reasons
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if map
            .get(&peer_id)
            .is_none_or(|reason| reason.reconnect_eligible())
        {
            map.insert(peer_id, DisconnectReason::Transport);
        }
    }

    pub(crate) fn clear_last_disconnect_reason(&self, peer_id: [u8; 32]) {
        self.last_disconnect_reasons
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&peer_id);
    }

    #[cfg(test)]
    pub(crate) fn expire_reconnect_suppression_for_test(&self, peer_id: [u8; 32]) {
        let mut map = self
            .reconnect_suppressions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = map.get_mut(&peer_id) {
            if let Some(expired) = Instant::now()
                .checked_sub(RECONNECT_SUPPRESSION_BOUNDED_TTL + Duration::from_secs(1))
            {
                entry.set_at = expired;
            } else {
                map.remove(&peer_id);
            }
        }
    }

    /// Returns `true` iff a live suppression tombstone currently blocks
    /// proactive redial of `peer_id`.
    ///
    /// Expired bounded tombstones (eviction/admin past their TTL) are pruned
    /// as they are observed; permanent tombstones (policy rejection,
    /// revocation, shutdown) never expire.
    #[must_use]
    pub fn is_reconnect_suppressed(&self, peer_id: [u8; 32]) -> bool {
        reconnect_suppression_is_live(self.reconnect_suppressions.as_ref(), peer_id)
    }

    #[cfg(test)]
    pub(crate) fn observe_suppressed_inbound_for_test(&self, probe: SuppressedInboundProbe) {
        *self.suppressed_inbound_probe.lock().unwrap() = Some(probe);
    }

    /// Gossip-plane admission verdict for a peer (issue #292, invariant A).
    ///
    /// This is the single predicate gossip-affecting consumers must consult;
    /// [`Self::is_connected`] stays ant-quic transport truth for lifecycle
    /// and transport-recovery callers (issue #241) and must never be used to
    /// decide gossip eligibility.
    ///
    /// `Suppressed` outranks transport truth: a peer with a live
    /// reconnect-suppression tombstone never reads `Admitted`, even while
    /// ant-quic still reports a connection — the transient windows the
    /// accept loop has not closed yet (#228/#292 accept-then-close) and an
    /// in-flight dial answered mid-handshake.
    pub async fn peer_admission(&self, peer_id: &AntPeerId) -> PeerAdmission {
        if self.is_reconnect_suppressed(peer_id.0) {
            return PeerAdmission::Suppressed;
        }
        // #1112 (review round 7): a live seed-pin rejection suppresses the
        // mismatching connection/session — never the whole identity. A peer
        // whose CURRENT session is the rejected one (or re-presents the
        // rejected identity at the mismatching address) never reads
        // gossip-admitted, on any path that left such a connection live;
        // a valid connection of the same identity elsewhere stays admitted.
        if self.seed_pin_rejected_session(peer_id).await {
            return PeerAdmission::Suppressed;
        }
        if !self.is_connected(peer_id).await {
            return PeerAdmission::NotConnected;
        }
        if self.plane_gate_allows(peer_id) {
            PeerAdmission::Admitted
        } else {
            PeerAdmission::PlanePending
        }
    }

    /// `true` iff `peer_id` is fully admitted to the gossip plane:
    /// transport-connected, unsuppressed, and plane-allowed (issue #292).
    ///
    /// Gossip consumers (eager-set seeds, pubsub/CRDT fanout, membership
    /// keepalives) must use this instead of raw [`Self::is_connected`].
    pub async fn is_peer_admitted(&self, peer_id: &AntPeerId) -> bool {
        self.peer_admission(peer_id).await == PeerAdmission::Admitted
    }

    /// Record a seed-pin rejection (issue #1112), scoped to the pinned
    /// address that mismatched. Test-only direct insert — every
    /// production refusal runs [`Self::refuse_seed_pin_mismatch_in`],
    /// which owns the TTL and the entry shape.
    #[cfg(test)]
    fn record_seed_pin_rejection(
        &self,
        addr: SocketAddr,
        answered: [u8; 32],
        generation: Option<u64>,
    ) {
        let ttl = self
            .test_seed_pin_rejection_ttl
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .unwrap_or(SEED_PIN_REJECTION_TTL);
        let expires_at = Instant::now() + ttl;
        let addr = normalize_v4_mapped_addr(addr);
        let mut rejected = self
            .seed_pin_rejections
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        rejected.insert(
            addr,
            SeedPinRejection {
                addr,
                answered,
                generation,
                expires_at,
            },
        );
    }

    /// Clear the seed-pin rejection for `addr` (#1112): a dial that
    /// MATCHED this address's pin set proves the address hosts a pinned
    /// identity again. Pair-scoped — a match at another address leaves
    /// this address's rejection in force, so no dial completion order can
    /// suppress a valid connection or resurrect a rejected one.
    fn clear_seed_pin_rejection(&self, addr: SocketAddr) {
        self.seed_pin_rejections
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&normalize_v4_mapped_addr(addr));
    }

    /// Live (unexpired) rejection entries, pruning expired ones.
    fn live_seed_pin_rejections(&self) -> Vec<SeedPinRejection> {
        let now = Instant::now();
        let mut rejected = self
            .seed_pin_rejections
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        rejected.retain(|_, entry| entry.expires_at > now);
        rejected.values().copied().collect()
    }

    /// Whether any live rejection entry names `peer_id` as the answered
    /// identity. Cheap pre-check so guards skip the transport read when
    /// nothing was rejected.
    fn any_live_seed_pin_rejection_for(&self, peer_id: [u8; 32]) -> bool {
        self.live_seed_pin_rejections()
            .iter()
            .any(|entry| entry.answered == peer_id)
    }

    /// Whether a live rejection refuses further dials of `addr`: the
    /// bounded backoff at the shared address-dial boundary (#1112). A
    /// pinned address that answered outside its pin set is not re-socketed
    /// until the window expires. The pair-scoped clear on a MATCH cannot
    /// end a live backoff in production — the pre-socket gate refuses the
    /// address while the entry lives, so no matching dial can run; the
    /// clear is defensive for paths that bypass the gate.
    fn seed_pin_addr_rejected(&self, addr: SocketAddr) -> bool {
        let addr = normalize_v4_mapped_addr(addr);
        self.live_seed_pin_rejections()
            .iter()
            .any(|entry| entry.addr == addr)
    }

    /// Whether a live seed-pin rejection refuses `peer`'s CURRENT
    /// transport session (#1112): the entry recorded for the identity
    /// names this session's generation — the connection the mismatch
    /// arrived on — or the session's remote address IS the rejected
    /// address (a fresh connection on the same bad address, e.g. an
    /// ant-quic internal coordinator dial that never passed x0x's seam).
    /// A generation is per-connection, so a valid connection of the same
    /// identity at another address — a different generation and address —
    /// stays admitted. An entry with no generation evidence stays
    /// ADDRESS-scoped (round 8): it refuses only a session on the
    /// rejected address, never the identity's sessions elsewhere. The
    /// final clause is the timeless pair verdict (round 8): a session
    /// whose remote address is a pinned address whose pin set excludes
    /// this identity is refused regardless of any recorded entry or its
    /// expiry — what catches an ant-quic-internal redial of a rejected
    /// seed after the backoff window lapses.
    fn seed_pin_rejects_current_session(&self, node: &LinkNode, peer: &AntPeerId) -> bool {
        // Cheapest gate first (round 17): with nothing pinned and nothing
        // recorded the guard is a no-op before the session lookups.
        if dial_pin_table().is_empty()
            && self
                .seed_pin_rejections
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .is_empty()
        {
            return false;
        }
        let session_addr = node
            .session_connection(peer)
            .and_then(|conn| conn.remote_address())
            .map(normalize_v4_mapped_addr);
        if session_addr.is_some_and(|addr| seed_pin_mismatch_at(addr, peer.0)) {
            return true;
        }
        let entries: Vec<_> = self
            .live_seed_pin_rejections()
            .into_iter()
            .filter(|entry| entry.answered == peer.0)
            .collect();
        if entries.is_empty() {
            return false;
        }
        let current_generation = node.current_connection_generation(peer);
        entries.iter().any(|entry| {
            let generation_matches = match entry.generation {
                Some(generation) => current_generation == Some(generation),
                // No generation evidence: the address clause below is the
                // only refusal (round 8) — never the whole identity.
                None => false,
            };
            generation_matches || session_addr.is_some_and(|addr| addr == entry.addr)
        })
    }

    /// Remember the address a connection GENERATION of `peer` lives on
    /// (#1112, round 11). Recorded wherever x0x observes a connection —
    /// the dial seams, the accept loop, and the receive pump while the
    /// frame's source generation is current — so the frame guard can
    /// evaluate the pin for a frame's OWN source session after that
    /// session closes, with no rejection entry needed.
    fn note_session_address(&self, peer: AntPeerId, generation: u64, addr: SocketAddr) {
        note_session_address_in(&self.session_addr_ledger, peer, generation, addr);
    }

    /// The address `generation` of `peer` was observed on, if any
    /// (#1112, round 11; read-time expiry, round 16: an entry past
    /// [`SESSION_ADDR_LEDGER_TTL`] reads as absent even when no later
    /// write pruned it).
    fn session_addr_for(&self, peer: &AntPeerId, generation: u64) -> Option<SocketAddr> {
        let now = Instant::now();
        let mut ledger = self
            .session_addr_ledger
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let entries = ledger.get_mut(peer)?;
        entries.retain(|(_, _, at)| now.duration_since(*at) < SESSION_ADDR_LEDGER_TTL);
        let addr = entries
            .iter()
            .find(|(gen, _, _)| *gen == generation)
            .map(|(_, addr, _)| *addr);
        if entries.is_empty() {
            ledger.remove(peer);
        }
        addr
    }

    /// Ledger an observed connection (#1112, round 11): the answered
    /// peer's CURRENT generation and the address the observation came
    /// from — the dial seams, so id-based dials (which never pass the
    /// address-dial seam) leave source-session evidence the frame guard
    /// can use after the session closes. Rounds 16-17: the generation is
    /// read on BOTH sides of the address read and must AGREE — a
    /// replacement landing in between would record the observed address
    /// against the replacement's generation.
    fn note_observed_connection(&self, node: &LinkNode, peer: &AntPeerId, addr: SocketAddr) {
        let observed = normalize_v4_mapped_addr(addr);
        let before = node.current_connection_generation(peer);
        let still_on_observed = node
            .session_connection(peer)
            .and_then(|conn| conn.remote_address())
            .is_some_and(|current| normalize_v4_mapped_addr(current) == observed);
        let after = node.current_connection_generation(peer);
        if still_on_observed && before.is_some() && before == after {
            self.note_session_address(*peer, before.unwrap_or_default(), observed);
        }
    }

    /// Whether a live rejection refuses a frame by its SOURCE session
    /// (#1112, rounds 10-14), cheapest clauses first so ordinary peers
    /// pay two short-lock map lookups:
    ///
    /// 1. a recorded rejection entry names this frame's generation (the
    ///    address-dial refusal's record, which outlives the close);
    /// 2. the session-address ledger (seed-address sessions only, round
    ///    14) maps the frame's generation to the address it lived on and
    ///    the timeless pair verdict decides on that (identity, address)
    ///    pair — covering id-based dials and internal redials, which
    ///    never pass the address-dial seam;
    /// 3. the frame rides the peer's CURRENT session: its address
    ///    decides, and an unpinned address admits (TOFU);
    /// 4. unknown provenance: ONLY a peer with a live rejection entry is
    ///    held to the fail-closed rule. Seed-address history alone never
    ///    refuses a frame of unknown provenance (Engineer ruling, 23 Oct
    ///    2026): the ledger makes provenance KNOWN where it can (clause
    ///    2), and a pin-matching seed's frames of an unobserved
    ///    generation keep flowing instead of being guessed at.
    fn seed_pin_rejects_frame(
        &self,
        node: &LinkNode,
        peer_id: &AntPeerId,
        source_generation: u64,
    ) -> bool {
        // Cheapest gate first (round 15): with nothing pinned and no
        // recorded entries the guard is a no-op before any lock.
        if dial_pin_table().is_empty()
            && self
                .seed_pin_rejections
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .is_empty()
        {
            return false;
        }
        if self
            .live_seed_pin_rejections()
            .iter()
            .any(|entry| entry.answered == peer_id.0 && entry.generation == Some(source_generation))
        {
            return true;
        }
        if let Some(addr) = self.session_addr_for(peer_id, source_generation) {
            return seed_pin_mismatch_at(addr, peer_id.0);
        }
        if node.current_connection_generation(peer_id) == Some(source_generation) {
            return node
                .session_connection(peer_id)
                .and_then(|conn| conn.remote_address())
                .is_some_and(|addr| seed_pin_mismatch_at(addr, peer_id.0));
        }
        self.any_live_seed_pin_rejection_for(peer_id.0)
    }

    /// [`Self::seed_pin_rejects_current_session`] for callers that hold
    /// only the node: resolves the transport backend first, then adds the
    /// any-connection clause — a frame or admission lookup names a peer,
    /// not a connection, so ANY current connection of the identity on a
    /// rejected address is refused, and so is any current connection on a
    /// pinned address whose pin set excludes the identity (the timeless
    /// pair verdict, round 8 — independent of backoff entries). The
    /// session check runs whenever pins exist, entry or not (round 9):
    /// `connected_peers()` metadata can lag a freshly materialized
    /// internal connection, and the session lookup reads the winner map
    /// the reader actually uses. Returns `false` before the transport
    /// read when the pin table is empty and no live rejection names the
    /// identity, so today's hot paths (no pins, nothing rejected) pay
    /// nothing.
    async fn seed_pin_rejected_session(&self, peer_id: &AntPeerId) -> bool {
        let has_entries = self.any_live_seed_pin_rejection_for(peer_id.0);
        if dial_pin_table().is_empty() && !has_entries {
            return false;
        }
        let node_guard = self.node.read().await;
        let Some(node) = node_guard.as_ref() else {
            return false;
        };
        if self.seed_pin_rejects_current_session(node, peer_id) {
            return true;
        }
        // The any-connection walk is confined to identities with a LIVE
        // REJECTION entry (Engineer ruling, 23 Oct 2026): a pin mismatch
        // refuses at every seam and records one, so entry-less identities
        // — including every pin-matching seed, whatever its ledger
        // history — never pay the connection-list scan on the receive
        // path.
        if !self.any_live_seed_pin_rejection_for(peer_id.0) {
            return false;
        }
        let rejected_addrs: Vec<SocketAddr> = self
            .live_seed_pin_rejections()
            .iter()
            .filter(|entry| entry.answered == peer_id.0)
            .map(|entry| entry.addr)
            .collect();
        node.connected_peers().await.iter().any(|conn| {
            if conn.peer_id != *peer_id {
                return false;
            }
            let TransportAddr::Udp(addr) = conn.remote_addr else {
                return false;
            };
            let addr = normalize_v4_mapped_addr(addr);
            rejected_addrs.contains(&addr) || seed_pin_mismatch_at(addr, peer_id.0)
        })
    }

    /// `set_at` of the live suppression tombstone for `peer_id`, if any.
    ///
    /// Test observable for issue #292 invariant F: refused dials/accepts
    /// must never refresh an existing tombstone.
    #[cfg(test)]
    pub(crate) fn reconnect_suppression_set_at(&self, peer_id: [u8; 32]) -> Option<Instant> {
        let map = self
            .reconnect_suppressions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let now = Instant::now();
        map.get(&peer_id)
            .filter(|s| s.is_live(now))
            .map(|s| s.set_at)
    }

    /// Install reverse Admin suppression for the single controlling task of
    /// the current-thread diamond fixture. This synchronous sequence is not
    /// an atomic absent-entry API for concurrent cross-thread callers.
    #[cfg(test)]
    pub(crate) fn suppress_admin_reconnect_for_testing(
        &self,
        peer_id: [u8; 32],
    ) -> Option<Instant> {
        {
            // Reject even expired occupancy, and never recover a poisoned lock.
            let map = self.reconnect_suppressions.lock().ok()?;
            if map.contains_key(&peer_id) {
                return None;
            }
        } // Release the inspection guard before the existing mechanism relocks.
        self.suppress_reconnect(peer_id, DisconnectReason::Admin);
        self.reconnect_suppression_set_at(peer_id)
    }

    /// Outbound dial choke point, pre-socket half (issue #292, invariant C).
    ///
    /// Every id-known outbound seam — [`Self::connect_peer`],
    /// [`Self::connect_peer_with_addrs`], [`Self::connect_cached_peer`],
    /// and `GossipTransport::dial` — must pass through here before opening
    /// a socket. A suppressed peer refuses with no socket, no event, no
    /// cache write, and no tombstone mutation (invariant F: a refused
    /// attempt must not refresh the tombstone). Address-only seams have no
    /// id pre-socket and use [`Self::dial_gated_answered`] after the
    /// handshake answers the id.
    async fn dial_gated_cached_addr(
        &self,
        addr: SocketAddr,
        origin: &'static str,
    ) -> NetworkResult<()> {
        let Some(cache) = self.bootstrap_cache.as_ref() else {
            return Ok(());
        };
        for peer in cache.all_peers().await {
            if peer.addresses.contains(&addr)
                && reconnect_suppression_is_live(
                    self.reconnect_suppressions.as_ref(),
                    peer.peer_id.0,
                )
            {
                tracing::warn!(
                    target: "x0x::connect",
                    origin,
                    %addr,
                    peer_id_prefix = %hex_prefix(&peer.peer_id.0, 4),
                    "dial refused: address maps to reconnect-suppressed peer (issue #292)"
                );
                return Err(NetworkError::ConnectionFailed(format!(
                    "dial of reconnect-suppressed peer {:?} refused ({origin})",
                    peer.peer_id
                )));
            }
        }
        Ok(())
    }

    async fn dial_gated(&self, peer_id: &AntPeerId, origin: &'static str) -> NetworkResult<()> {
        // #484 (code review r2 item 1): async read — the previous
        // blocking_read() panics inside the async runtime. The self-check
        // is the shared pre-dial invariant (r1 item 5).
        {
            let node_guard = self.node.read().await;
            if let Some(node) = node_guard.as_ref() {
                if node.peer_id() == *peer_id {
                    tracing::warn!(
                        target: "x0x::connect",
                        origin,
                        "#484: dial of SELF refused (never self-dial)"
                    );
                    return Err(NetworkError::ConnectionFailed(format!(
                        "#484: dial of self refused ({origin})"
                    )));
                }
            }
        }
        if reconnect_suppression_is_live(self.reconnect_suppressions.as_ref(), peer_id.0) {
            tracing::warn!(
                target: "x0x::connect",
                origin,
                peer_id_prefix = %hex_prefix(&peer_id.0, 4),
                "dial refused: peer is reconnect-suppressed (issue #292)"
            );
            return Err(NetworkError::ConnectionFailed(format!(
                "dial of reconnect-suppressed peer {:?} refused ({origin})",
                peer_id
            )));
        }
        Ok(())
    }

    /// Outbound dial choke point, post-handshake half (issue #292,
    /// invariant C).
    ///
    /// Re-checks the suppression tombstone against the id the handshake
    /// *answered*, so a tombstone that landed mid-dial never admits. Used by
    /// [`Self::connect_addr`] (address-only: no id is known pre-socket, so
    /// this is the only gate) and re-run by the id-known seams after their
    /// socket completes, before any cache write, `PeerConnected`, or plane
    /// admission. The transient connection is closed with a plain transport
    /// disconnect — never [`Self::disconnect_with_reason`], whose
    /// `suppress_reconnect` would refresh the tombstone (invariant F).
    async fn dial_gated_answered(
        &self,
        node: &LinkNode,
        answered: &AntPeerId,
        origin: &'static str,
    ) -> NetworkResult<()> {
        // #484 (code review r2 item 2): an address-only dial that ANSWERS
        // as self must be rejected before bookkeeping — the pre-socket
        // gate cannot know the id for address-only dials.
        if node.peer_id() == *answered {
            tracing::warn!(
                target: "x0x::connect",
                origin,
                "#484: address-only dial answered as SELF; closing and refusing"
            );
            if let Err(e) = node.disconnect(answered).await {
                tracing::debug!(
                    target: "x0x::connect",
                    origin,
                    error = %e,
                    "close of self-answered dial failed"
                );
            }
            return Err(NetworkError::ConnectionFailed(format!(
                "#484: dial answered as self; closed ({origin})"
            )));
        }
        if reconnect_suppression_is_live(self.reconnect_suppressions.as_ref(), answered.0) {
            tracing::warn!(
                target: "x0x::connect",
                origin,
                peer_id_prefix = %hex_prefix(&answered.0, 4),
                "dial closed post-handshake: answered peer is reconnect-suppressed (issue #292)"
            );
            if let Err(e) = node.disconnect(answered).await {
                tracing::debug!(
                    target: "x0x::connect",
                    origin,
                    peer_id_prefix = %hex_prefix(&answered.0, 4),
                    error = %e,
                    "close of suppressed answered dial failed"
                );
            }
            return Err(NetworkError::ConnectionFailed(format!(
                "dial answered reconnect-suppressed peer {:?}; closed ({origin})",
                answered
            )));
        }
        Ok(())
    }

    /// The guarded-send admission policy (#292/#206/#1112), recomputed at
    /// EVERY enforcement point — the pre-wait refusal in
    /// `send_to_peer_guarded` and the post-`open_uni` callback. The
    /// callback recheck is what stops a rejection that lands while the
    /// stream waits for credit from admitting gossip bytes (#1112 review
    /// round 7): the seed-pin term reads the live rejection map against
    /// the CURRENT session, so state that changed during the wait changes
    /// the verdict.
    fn guarded_send_policy_allows(&self, node: &LinkNode, ant_peer: &AntPeerId) -> bool {
        !self.is_reconnect_suppressed(ant_peer.0)
            && !self.seed_pin_rejects_current_session(node, ant_peer)
            && self.plane_gate_allows(ant_peer)
    }

    /// Gossip-plane gate (issue #206).
    ///
    /// Returns `true` when gossip traffic with `peer` is plane-allowed:
    /// always when isolation is off (`network_id` unset); only for
    /// plane-cleared peers when on. Pending peers are promoted to
    /// legacy-cleared once one connection generation has served the whole
    /// [`PLANE_LEGACY_GRACE`] — peers running pre-#206 code never send a
    /// hello, and refusing them forever would partition a mixed-version
    /// fleet. See [`plane_gate_step`] for the rules (#1403).
    fn plane_gate_allows(&self, peer: &AntPeerId) -> bool {
        if self.config.network_id.is_none() {
            return true;
        }
        // Issue #1403: the legacy grace counts per connection generation.
        // Read the live generation with no async wait: `try_read` on the
        // node slot, then a short synchronous lookup under the ant-quic
        // lifecycle read lock (or the Sim fabric lock). A busy node slot
        // (only teardown takes its write lock) or no live connection reads
        // as `None`: no clock starts, and the grace admits nothing.
        let current = self.try_connection_generation(peer).ok().flatten();
        let mut map = match self.plane_peers.lock() {
            Ok(m) => m,
            Err(poisoned) => poisoned.into_inner(),
        };
        // #1403 R2: apply the queued lifecycle events before the decision.
        // A published winner change (`Replaced`) voids a running clock and
        // a legacy admission, also when ant-quic later restores the
        // superseded connection with its old generation number. A change
        // that ant-quic has not published yet is not fenced: see the
        // residual at `drain_plane_lifecycle` (D281, ant-quic#330).
        drain_plane_lifecycle(&self.plane_lifecycle, &mut map);
        plane_gate_step(
            &mut map,
            *peer,
            current,
            || plane_recently_cleared(&self.plane_cleared_at, peer),
            self.config.require_plane_hello,
            Instant::now(),
        )
    }

    fn strict_plane_gate_blocks_direct(&self, peer: &AntPeerId) -> bool {
        self.config.require_plane_hello
            && self.config.network_id.is_some()
            && !self.plane_gate_allows(peer)
    }

    /// Peers for which ant-quic still has a routable transport winner.
    ///
    /// The repaired ant-quic connectivity surface filters its outer peer table
    /// through the transport-aware send predicate: a canonical QUIC winner or
    /// an active constrained connection. Keep that predicate authoritative
    /// here instead of rebuilding a QUIC-only approximation from
    /// `ConnectionHealth`.
    pub async fn send_ready_peers(&self) -> Vec<AntPeerId> {
        let Some(node) = self.node.read().await.as_ref().cloned() else {
            return Vec::new();
        };
        send_ready_peer_ids(node.connected_peers().await)
    }

    /// Send-ready peers eligible as gossip carriers under plane isolation
    /// (issue #206): all routable transport winners when isolation is off,
    /// only plane-cleared winners when on. Use this instead of
    /// [`Self::connected_peers`] when seeding gossip peer sets (PlumTree
    /// eager sets, membership keepalives) so stale outer-table entries and
    /// cross-plane or not-yet-verified peers never enter the gossip plane.
    ///
    /// Issue #292, invariant A: eligibility is decided by
    /// [`Self::peer_admission`], never raw transport truth — a
    /// transport-connected peer with a live suppression tombstone is
    /// excluded even inside the transient accept-to-close window.
    pub(crate) async fn gossip_plane_peers(&self) -> Vec<AntPeerId> {
        select_gossip_peers(
            self.send_ready_peers(),
            |peer| async move { self.peer_admission(&peer).await },
            #[cfg(test)]
            None,
        )
        .await
    }

    #[cfg(test)]
    pub(crate) async fn gossip_plane_peers_recorded(
        &self,
        recorder: &gossip_selection_diagnostics::Recorder,
    ) -> Vec<AntPeerId> {
        select_gossip_peers(
            self.send_ready_peers(),
            |peer| async move { self.peer_admission(&peer).await },
            Some(recorder),
        )
        .await
    }

    /// Handle an inbound plane hello (issue #206).
    ///
    /// Matching plane: the peer is cleared for gossip. Mismatched plane:
    /// the peer is a cross-plane contaminant — it is evicted from the
    /// bootstrap cache (so it cannot persist into the next restart's
    /// Phase 0/1 redials) and disconnected with a
    /// [`DisconnectReason::PolicyRejection`] tombstone so no reconnect
    /// path re-dials it.
    ///
    /// Issue #292 invariant E (PlaneRefuse): this is the plane-refusal path.
    /// [`Self::disconnect_with_reason`] calls [`Self::suppress_reconnect`]
    /// *before* the QUIC close, so `peer_admission` returns `Suppressed`
    /// immediately — the `PlanePending → Admitted` transition is permanently
    /// blocked with no window between mismatch detection and suppression.
    /// Invariant E is therefore subsumed by invariant A plus the ordering
    /// contract of `disconnect_with_reason`; see
    /// `docs/design/292-plane-gate-churn-model.md` for the full proof.
    async fn plane_handle_hello(&self, peer: AntPeerId, their_plane: &str) {
        let Some(our_plane) = &self.config.network_id else {
            return;
        };
        if their_plane == our_plane {
            let already_cleared = {
                let mut map = match self.plane_peers.lock() {
                    Ok(m) => m,
                    Err(poisoned) => poisoned.into_inner(),
                };
                matches!(
                    map.insert(peer, PlanePeerState::Cleared),
                    Some(PlanePeerState::Cleared)
                )
            };
            record_plane_cleared(&self.plane_cleared_at, peer);
            self.plane_admitted_notify.notify_waiters();
            if already_cleared && should_send_plane_hello_reply(&self.plane_hello_replied_at, peer)
            {
                let frame = build_plane_hello_frame(our_plane);
                let node = Arc::clone(&self.node);
                let bandwidth = Arc::clone(&self.bandwidth);
                let upload_cap = Arc::clone(&self.upload_cap);
                tokio::spawn(async move {
                    let node = node.read().await.as_ref().cloned();
                    if let Some(node) = node {
                        match tokio::time::timeout(
                            PLANE_HELLO_RETRY_INTERVAL,
                            node.send(&peer, &frame),
                        )
                        .await
                        {
                            Ok(Ok(())) => {
                                let bytes = frame.len() as u64;
                                bandwidth.record_sent(BandwidthKind::Other, bytes);
                                upload_cap.record_sent(UploadClass::NeverWait, bytes);
                            }
                            Ok(Err(e)) => tracing::debug!(
                                target: "x0x::connect",
                                peer_id_prefix = %hex_prefix(&peer.0, 4),
                                error = %e,
                                "plane hello reply send failed"
                            ),
                            Err(_) => tracing::debug!(
                                target: "x0x::connect",
                                peer_id_prefix = %hex_prefix(&peer.0, 4),
                                "plane hello reply send timed out"
                            ),
                        }
                    }
                });
            }
            tracing::debug!(
                target: "x0x::connect",
                peer_id_prefix = %hex_prefix(&peer.0, 4),
                plane = %our_plane,
                "gossip-plane peer cleared"
            );
            return;
        }
        tracing::warn!(
            target: "x0x::connect",
            peer_id_prefix = %hex_prefix(&peer.0, 4),
            our_plane = %our_plane,
            their_plane = %their_plane,
            "gossip-plane mismatch: refusing cross-plane peer (issue #206)"
        );
        {
            let mut map = match self.plane_peers.lock() {
                Ok(m) => m,
                Err(poisoned) => poisoned.into_inner(),
            };
            map.remove(&peer);
        }
        {
            let mut cleared = match self.plane_cleared_at.lock() {
                Ok(m) => m,
                Err(poisoned) => poisoned.into_inner(),
            };
            cleared.remove(&peer);
        }
        if let Some(cache) = &self.bootstrap_cache {
            cache.remove(&peer).await;
        }
        if let Err(e) = self
            .disconnect_with_reason(&peer, DisconnectReason::PolicyRejection)
            .await
        {
            tracing::debug!(
                target: "x0x::connect",
                peer_id_prefix = %hex_prefix(&peer.0, 4),
                error = %e,
                "cross-plane peer disconnect after plane mismatch failed"
            );
        }
    }

    /// Spawn the plane gatekeeper task (issue #206).
    ///
    /// Subscribes to BOTH connection signals:
    /// - the x0x network event stream (outbound dials, inbound accepts,
    ///   pool/admin disconnects), and
    /// - ant-quic's peer-lifecycle stream, which additionally covers
    ///   connections ant-quic creates internally — first-party mDNS
    ///   auto-connect, the #206 contamination vector — without any x0x
    ///   dial or accept passing through `NetworkEvent::PeerConnected`.
    ///
    /// On connect it registers the peer as plane-pending and sends our
    /// plane hello; on disconnect it drops the bookkeeping so a later
    /// reconnect re-verifies. A no-op task when isolation is off.
    fn spawn_plane_gatekeeper(&self) -> tokio::task::JoinHandle<()> {
        let Some(plane_id) = self.config.network_id.clone() else {
            return tokio::spawn(async {});
        };
        let plane_peers = Arc::clone(&self.plane_peers);
        let plane_cleared_at = Arc::clone(&self.plane_cleared_at);
        let plane_lifecycle = Arc::clone(&self.plane_lifecycle);
        let node = Arc::clone(&self.node);
        let bandwidth = Arc::clone(&self.bandwidth);
        let upload_cap = Arc::clone(&self.upload_cap);
        let connection_pool = Arc::clone(&self.connection_pool);
        let require_plane_hello = self.config.require_plane_hello;
        let mut events = self.event_sender.subscribe();

        tokio::spawn(async move {
            debug!("NetworkNode plane gatekeeper started");
            let mut lifecycle = {
                let guard = node.read().await;
                guard.as_ref().map(|node| node.subscribe_all_peer_events())
            };
            // Hello sends are best-effort on a connection that may still be
            // settling; a lost hello must not degrade a new-code cross-plane
            // peer into a legacy-grace admit. Re-send to every still-Pending
            // peer on a short tick until it clears, is refused, or the grace
            // admits it as genuinely legacy.
            let mut rehello = tokio::time::interval(PLANE_HELLO_RETRY_INTERVAL);
            rehello.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                let event = tokio::select! {
                    _ = rehello.tick() => {
                        let now = Instant::now();
                        let (pending, expired): (Vec<AntPeerId>, Vec<(AntPeerId, u64)>) = {
                            let mut map = match plane_peers.lock() {
                                Ok(m) => m,
                                Err(poisoned) => poisoned.into_inner(),
                            };
                            drain_plane_lifecycle(&plane_lifecycle, &mut map);
                            let mut pending = Vec::new();
                            let mut expired = Vec::new();
                            for (peer, state) in map.iter() {
                                if let PlanePeerState::Pending { since, generation } = *state {
                                    if require_plane_hello
                                        && now.duration_since(since) >= PLANE_LEGACY_GRACE
                                    {
                                        expired.push((*peer, generation));
                                    } else {
                                        pending.push(*peer);
                                    }
                                }
                            }
                            (pending, expired)
                        };
                        if !expired.is_empty() {
                            let live_node = node.read().await.as_ref().cloned();
                            if let Some(live_node) = live_node {
                                for (peer, expected_generation) in expired {
                                    let live_gen = live_node
                                        .current_connection_generation(&peer)
                                        .filter(|g| *g != STALE_GENERATION_SENTINEL);
                                    if live_gen != Some(expected_generation) {
                                        continue;
                                    }
                                    if plane_recently_cleared(&plane_cleared_at, &peer) {
                                        continue;
                                    }
                                    let still_expired = {
                                        let mut map = match plane_peers.lock() {
                                            Ok(m) => m,
                                            Err(poisoned) => poisoned.into_inner(),
                                        };
                                        match map.get(&peer).copied() {
                                            Some(PlanePeerState::Pending { generation, .. })
                                                if generation == expected_generation =>
                                            {
                                                map.remove(&peer);
                                                true
                                            }
                                            _ => false,
                                        }
                                    };
                                    if !still_expired {
                                        continue;
                                    }
                                    tracing::warn!(
                                        target: "x0x::connect",
                                        peer_id_prefix = %hex_prefix(&peer.0, 4),
                                        plane = %plane_id,
                                        "gossip-plane hello timed out under require_plane_hello: disconnecting peer without permanent ban (issue #2528)"
                                    );
                                    if let Err(e) = live_node.disconnect(&peer).await {
                                        tracing::debug!(
                                            target: "x0x::connect",
                                            peer_id_prefix = %hex_prefix(&peer.0, 4),
                                            error = %e,
                                            "peer disconnect after plane hello timeout failed"
                                        );
                                    }
                                    connection_pool.record_disconnected(&peer);
                                }
                            }
                        }
                        if !pending.is_empty() {
                            let frame = build_plane_hello_frame(&plane_id);
                            let node = node.read().await.as_ref().cloned();
                            if let Some(node) = node {
                                for peer in pending {
                                    if node.send(&peer, &frame).await.is_ok() {
                                        let bytes = frame.len() as u64;
                                        bandwidth.record_sent(BandwidthKind::Other, bytes);
                                        upload_cap.record_sent(UploadClass::NeverWait, bytes);
                                    }
                                }
                            }
                        }
                        continue;
                    }
                    event = events.recv() => {
                        match event {
                            Ok(event) => GatekeeperEvent::Network(event),
                            Err(broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                    lifecycle_event = async {
                        match lifecycle.as_mut() {
                            Some(rx) => rx.recv().await,
                            None => std::future::pending().await,
                        }
                    } => {
                        match lifecycle_event {
                            Ok((peer, event)) => GatekeeperEvent::Lifecycle(peer, event),
                            Err(broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(broadcast::error::RecvError::Closed) => {
                                // Node is gone (shutdown): stop listening on
                                // this arm but keep draining network events.
                                lifecycle = None;
                                continue;
                            }
                        }
                    }
                };
                match event {
                    GatekeeperEvent::Network(NetworkEvent::PeerConnected { peer_id, .. })
                    | GatekeeperEvent::Lifecycle(
                        ant_quic::PeerId(peer_id),
                        ant_quic::PeerLifecycleEvent::Established { .. },
                    ) => {
                        plane_note_connected(
                            &plane_id,
                            &plane_peers,
                            &plane_cleared_at,
                            &node,
                            &bandwidth,
                            &upload_cap,
                            peer_id,
                            false,
                        )
                        .await;
                    }
                    GatekeeperEvent::Lifecycle(
                        ant_quic::PeerId(peer_id),
                        ant_quic::PeerLifecycleEvent::Replaced { .. },
                    ) => {
                        // A fresh connection generation for a peer we may
                        // already have cleared: re-gate until its hello on
                        // the new connection re-verifies the plane.
                        plane_note_connected(
                            &plane_id,
                            &plane_peers,
                            &plane_cleared_at,
                            &node,
                            &bandwidth,
                            &upload_cap,
                            peer_id,
                            true,
                        )
                        .await;
                    }
                    GatekeeperEvent::Network(NetworkEvent::PeerDisconnected {
                        peer_id, ..
                    }) => {
                        plane_note_closed(&plane_peers, ant_quic::PeerId(peer_id), None);
                    }
                    GatekeeperEvent::Lifecycle(
                        ant_quic::PeerId(peer_id),
                        ant_quic::PeerLifecycleEvent::Closed { generation, .. },
                    ) => {
                        plane_note_closed(
                            &plane_peers,
                            ant_quic::PeerId(peer_id),
                            Some(generation),
                        );
                    }
                    _ => {}
                }
            }
            debug!("NetworkNode plane gatekeeper stopped");
        })
    }

    /// Get list of connected peer IDs.
    ///
    /// # Returns
    ///
    /// Vector of connected peer IDs.
    pub async fn connected_peers(&self) -> Vec<AntPeerId> {
        let node = self.node.read().await.as_ref().cloned();
        match node {
            Some(node) => node
                .connected_peers()
                .await
                .iter()
                .map(|conn| conn.peer_id)
                .collect(),
            None => Vec::new(),
        }
    }

    /// Return connected peer IDs alongside whether each active link uses a
    /// transport-level relay (`TraversalMethod::Relay`).
    pub(crate) async fn connected_peers_with_relay(&self) -> Vec<(AntPeerId, bool)> {
        let node = self.node.read().await.as_ref().cloned();
        match node {
            Some(node) => node
                .connected_peers()
                .await
                .into_iter()
                .map(|conn| {
                    (
                        conn.peer_id,
                        matches!(conn.traversal_method, ant_quic::TraversalMethod::Relay),
                    )
                })
                .collect(),
            None => Vec::new(),
        }
    }

    /// Snapshot of the endpoint's mDNS browsing/advertising state and
    /// discovered LAN peers (`ant-quic` 0.37.2).
    ///
    /// Returns `None` when the network node is not yet initialised or runs on
    /// an in-memory simulation link.
    pub async fn mdns_snapshot(&self) -> Option<ant_quic::mdns::MdnsSnapshot> {
        let node = self.node.read().await.as_ref().cloned()?;
        Some(node.quic()?.inner_endpoint().mdns_snapshot())
    }

    /// Connected peers with the locally observed origin of each connection
    /// (issue #1112): the transport's remote address and whether the path
    /// is direct. This is observation, not announcement — the address came
    /// from the socket, and a relayed path marks `direct = false` because
    /// then the observed address names the relay.
    pub(crate) async fn connected_peer_origins(&self) -> Vec<PeerOrigin> {
        let node = self.node.read().await.as_ref().cloned();
        let Some(node) = node else {
            return Vec::new();
        };
        node.connected_peers()
            .await
            .into_iter()
            .map(|conn| PeerOrigin {
                peer_id: conn.peer_id,
                // #484/#1380 (review round 2): a dual-stack socket
                // reports IPv4 peers in v4-mapped form; normalize so the
                // observed IP compares equal to the seed/announced forms.
                remote_addr: match conn.remote_addr {
                    TransportAddr::Udp(addr) => Some(normalize_v4_mapped_addr(addr)),
                    _ => None,
                },
                direct: conn.traversal_method.is_direct(),
            })
            .collect()
    }

    /// Check if connected to a specific peer.
    ///
    /// # Arguments
    ///
    /// * `peer_id` - The peer's ID to check.
    ///
    /// # Returns
    ///
    /// True if connected to the peer.
    pub async fn is_connected(&self, peer_id: &AntPeerId) -> bool {
        let node = self.node.read().await.as_ref().cloned();
        match node {
            Some(node) => node.is_connected(peer_id).await,
            None => false,
        }
    }

    /// Return the current gossip receive queue depth and max capacity.
    ///
    /// This is sampled by the gossip runtime dispatcher before handling each
    /// dequeued message so diagnostics can distinguish handler stalls from
    /// network receiver back-pressure.
    #[must_use]
    pub fn gossip_recv_queue_depth(&self, stream_type: GossipStreamType) -> (usize, usize) {
        let (available, max) = match stream_type {
            GossipStreamType::PubSub => (
                self.recv_pubsub_tx.capacity(),
                self.recv_pubsub_tx.max_capacity(),
            ),
            GossipStreamType::Membership => (
                self.recv_membership_tx.capacity(),
                self.recv_membership_tx.max_capacity(),
            ),
            GossipStreamType::Bulk => (
                self.recv_bulk_tx.capacity(),
                self.recv_bulk_tx.max_capacity(),
            ),
        };
        (max.saturating_sub(available), max)
    }

    /// Snapshot ant-quic → gossip receive-pump diagnostics.
    #[must_use]
    pub fn recv_pump_diagnostics(&self) -> RecvPumpDiagnosticsSnapshot {
        self.recv_pump_diagnostics.snapshot()
    }

    /// (#1380 M1 `seed_reachable`) The configured bootstrap seeds, and how
    /// many of them currently hold a connected peer — measured from the
    /// connection table this node actually holds, not from ant-quic's
    /// `connected_bootstrap_nodes` counter. That counter only advances
    /// from ant-quic's own `connect_known_peers()`; x0x joins through
    /// [`NetworkNode::connect_addr`] (`join_network` phase 2), so a
    /// successful join left the counter at zero and healthy seeded nodes
    /// read degraded (RC3 review of #1380). Both sides are normalized
    /// through `count_reachable_seeds` before matching (RC5 review of
    /// #1380). Counts only: the auth-exempt verdict never reports seed
    /// addresses.
    pub async fn seed_reachability(&self) -> (u64, u64) {
        if self.config.bootstrap_nodes.is_empty() {
            return (0, 0);
        }
        let observed_udp = match self.node.read().await.as_ref() {
            Some(link) => link
                .connected_peers()
                .await
                .iter()
                .filter_map(|conn| match conn.remote_addr {
                    TransportAddr::Udp(addr) => Some(addr),
                    _ => None,
                })
                .collect::<Vec<SocketAddr>>(),
            // No transport yet: every configured seed is unreachable.
            None => Vec::new(),
        };
        count_reachable_seeds(&self.config.bootstrap_nodes, &observed_udp)
    }

    /// Transport-layer diagnostics for the #368 connection-zombie hunt.
    ///
    /// Divergence between `active_connections` and the x0x-visible peer
    /// count is the zombie/duplicate-connection signal: ant-quic connection
    /// objects that x0x's peer map no longer tracks (simultaneous-open
    /// races, redials that replace but do not close) — each pinning its
    /// send-window and receive-assembler quota.
    pub async fn transport_diagnostics(&self) -> TransportDiagnosticsSnapshot {
        let node = self.node.read().await.as_ref().cloned();
        let Some(node) = node else {
            return TransportDiagnosticsSnapshot::default();
        };
        let Some(quic) = node.quic() else {
            return TransportDiagnosticsSnapshot::default();
        };
        let endpoint = quic.inner_endpoint();
        let stats = endpoint.stats().await;
        let conns = endpoint.connected_peers().await;
        let mut snap = TransportDiagnosticsSnapshot::from_parts(&stats, &conns);
        snap.churn = Some(self.churn.snapshot());
        // #368 gate 4: proto-level retention surfaces (ant-quic 0.27.42).
        snap.quic_open_connections =
            u64::try_from(endpoint.quic_open_connections()).unwrap_or(u64::MAX);
        snap.reader_handle_count =
            u64::try_from(endpoint.reader_handle_count().await).unwrap_or(u64::MAX);
        snap.peer_activity_count =
            u64::try_from(endpoint.peer_activity_count().await).unwrap_or(u64::MAX);
        snap.connected_peers_map_len =
            u64::try_from(endpoint.connected_peers_map_len().await).unwrap_or(u64::MAX);
        // #368 gate 5: buffered-bytes totals over live + draining conns.
        let (send_unacked, recv_buffered, streams_unread, conns_counted) =
            endpoint.buffered_bytes_totals();
        snap.send_unacked_bytes = send_unacked;
        snap.recv_buffered_bytes = recv_buffered;
        snap.recv_streams_with_unread = u64::try_from(streams_unread).unwrap_or(u64::MAX);
        snap.connections_counted = u64::try_from(conns_counted).unwrap_or(u64::MAX);
        snap.orphan_connections_closed = endpoint.orphan_connections_closed();
        snap
    }

    /// Gracefully shut down the node: abort the background tasks, close all
    /// connections, and shut down the ant-quic node.
    ///
    /// The background receiver and accept loops park in `recv()`/`accept().await`
    /// with endpoint clones. They are aborted and joined before the node is
    /// taken and shut down, so those operations no longer own the transport.
    ///
    /// Compatibility wrapper for callers that cannot consume a typed shutdown
    /// result. Release-sensitive callers must use [`try_shutdown`](Self::try_shutdown).
    pub async fn shutdown(&self) {
        if let Err(error) = self.try_shutdown().await {
            warn!(%error, "network shutdown did not fully release its resources");
        }
    }

    /// Gracefully shut down the node and report whether ant-quic released its
    /// resources. The first call owns the teardown; every concurrent or later
    /// call observes the same terminal result, including failures.
    ///
    /// The teardown worker is detached from the initiating future so caller
    /// cancellation cannot abandon a consumed ant node or erase its result.
    pub async fn try_shutdown(&self) -> NetworkResult<()> {
        let node = Arc::clone(&self.node);
        let background_tasks = Arc::clone(&self.background_tasks);
        let one_sided_repair_task = Arc::clone(&self.one_sided_repair_task);
        let one_sided_probe_flights = Arc::clone(&self.one_sided_probe_flights);
        let in_flight_peer_dials = Arc::clone(&self.in_flight_peer_dials);
        let authenticated_sessions = Arc::clone(&self.authenticated_sessions);
        #[cfg(test)]
        let shutdown_failure = Arc::clone(&self.shutdown_failure_for_test);
        #[cfg(test)]
        let registry_clear_pause = Arc::clone(&self.registry_clear_pause_for_test);
        self.shutdown_state
            .run(async move {
                let repair = match one_sided_repair_task.lock() {
                    Ok(mut slot) => slot.take(),
                    Err(poisoned) => poisoned.into_inner().take(),
                };
                if let Some(handle) = repair {
                    handle.abort();
                    let _ = handle.await;
                }
                // A probe flight can outlive its outer bound by design, so
                // teardown aborts and joins them too. Aborting is safe here:
                // the endpoint is going away, so ant-quic's in-flight mark
                // no longer matters.
                let flights: Vec<tokio::task::JoinHandle<()>> = match one_sided_probe_flights.lock()
                {
                    Ok(mut flights) => flights.drain(..).collect(),
                    Err(poisoned) => poisoned.into_inner().drain(..).collect(),
                };
                for flight in &flights {
                    flight.abort();
                }
                for flight in flights {
                    let _ = flight.await;
                }
                let peer_dial_handles: Vec<tokio::task::JoinHandle<()>> = {
                    let mut table = in_flight_peer_dials
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    table.shutting_down = true;
                    for flight in table.active.values() {
                        flight.cancel.cancel();
                    }
                    table.active.clear();
                    table.tasks.drain().map(|(_, handle)| handle).collect()
                };
                for handle in &peer_dial_handles {
                    handle.abort();
                }
                for handle in peer_dial_handles {
                    let _ = handle.await;
                }
                let handles: Vec<tokio::task::JoinHandle<()>> = match background_tasks.lock() {
                    Ok(mut tasks) => tasks.drain(..).collect(),
                    Err(poisoned) => poisoned.into_inner().drain(..).collect(),
                };
                for handle in &handles {
                    handle.abort();
                }
                // Await aborted tasks so their Node clones are gone before the
                // sole owned Node is consumed by ant-quic shutdown.
                for handle in handles {
                    let _ = handle.await;
                }

                let node = {
                    let mut node_guard = node.write().await;
                    node_guard.take()
                };
                // Drop the retained session-registry connections before the
                // transport shuts down. The registry has refused inserts
                // since teardown started (#1277), so nothing re-enters it.
                clear_session_registry(&authenticated_sessions);
                #[cfg(test)]
                {
                    let pause = registry_clear_pause
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .take();
                    if let Some((cleared, resume)) = pause {
                        let _ = cleared.send(());
                        let _ = resume.await;
                    }
                }
                let Some(node) = node else {
                    return Err(
                        "network node was absent before shutdown established a result".to_string(),
                    );
                };
                let released = node.try_shutdown().await;
                // Belt and braces (#1277): clear again once the transport is
                // down, whatever its result, so no session handle outlives
                // teardown even if an insert path ever skips the check.
                clear_session_registry(&authenticated_sessions);
                released.map_err(|error| error.to_string())?;
                #[cfg(test)]
                if let Some(error) = shutdown_failure
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take()
                {
                    return Err(error);
                }
                Ok(())
            })
            .await
    }

    /// Inject a terminal failure after the real node teardown completes.
    #[cfg(test)]
    pub(crate) fn fail_shutdown_for_test(&self, error: impl Into<String>) {
        *self
            .shutdown_failure_for_test
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(error.into());
    }

    /// Arm a one-shot pause in the teardown worker right after it clears the
    /// session registry, before it shuts the transport down (#1277). The
    /// worker sends on `cleared`, then waits for `resume` (or for its sender
    /// to drop).
    #[cfg(test)]
    pub(crate) fn pause_shutdown_after_registry_clear_for_test(
        &self,
        cleared: tokio::sync::oneshot::Sender<()>,
        resume: tokio::sync::oneshot::Receiver<()>,
    ) {
        *self
            .registry_clear_pause_for_test
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((cleared, resume));
    }

    #[cfg(test)]
    pub(crate) fn pause_next_peer_dial_for_test(
        &self,
        peer_id: AntPeerId,
        reached: tokio::sync::oneshot::Sender<()>,
        resume: tokio::sync::oneshot::Receiver<()>,
    ) {
        self.peer_dial_pause_for_test
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(peer_id, (reached, resume));
    }

    #[cfg(test)]
    pub(crate) fn peer_dial_executions_for_test(&self) -> usize {
        self.peer_dial_executions_for_test.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(crate) fn in_flight_peer_dial_count_for_test(&self) -> usize {
        self.in_flight_peer_dials
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .active
            .len()
    }

    #[cfg(test)]
    pub(crate) fn in_flight_peer_dial_waiters_for_test(&self, peer_id: &AntPeerId) -> usize {
        self.in_flight_peer_dials
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .active
            .get(peer_id)
            .map_or(0, |flight| flight.waiters.load(Ordering::Acquire))
    }

    /// Drive one outbound dial unless network teardown has started (#1262).
    ///
    /// A QUIC handshake in flight owns ant-quic connection state, and that
    /// state owns the endpoint's original UDP socket. ant-quic's shutdown
    /// closes the connections it has registered, but not a handshake that
    /// is still being dialled. A dial that outlives the start of teardown
    /// (a bootstrap dial to an offline seed, or a reconnect to a peer that
    /// already stopped) therefore keeps the bound port open past the
    /// socket-release deadline, and shutdown fails with
    /// `weak_socket_owner_still_live`. Dropping the dial future drops the
    /// handshake, which closes it; it then drains inside ant-quic's bounded
    /// idle wait.
    ///
    /// Returns `None` when teardown starts first. The caller reports a
    /// [`NetworkError::ConnectionFailed`] from [`dial_abandoned`] and records
    /// nothing about the peer: an abandoned dial is not evidence that the
    /// peer is unreachable.
    async fn dial_until_teardown<F: std::future::Future>(&self, dial: F) -> Option<F::Output> {
        let teardown = &self.shutdown_state.teardown;
        tokio::select! {
            biased;
            () = teardown.cancelled() => None,
            output = dial => Some(output),
        }
    }

    /// Get a clone of the inner node, returning an error if not initialized.
    ///
    /// This helper reduces boilerplate in methods that need exclusive
    /// access to the node after releasing the read lock.
    async fn require_node(&self) -> NetworkResult<LinkNode> {
        if self.shutdown_state.started.load(Ordering::Acquire) {
            return Err(NetworkError::NodeError(
                "network is shutting down".to_string(),
            ));
        }
        self.node
            .read()
            .await
            .as_ref()
            .cloned()
            .ok_or_else(|| NetworkError::NodeCreation("Node not initialized".to_string()))
    }

    /// Get the local peer ID.
    ///
    /// # Returns
    ///
    /// The PeerId for this node.
    pub fn peer_id(&self) -> AntPeerId {
        self.peer_id
    }

    /// A copy of the signer bound to the authenticated transport identity.
    pub(crate) fn pubsub_signing_key(&self) -> saorsa_gossip_identity::MlDsaKeyPair {
        self.transport_signing_key.0.as_ref().clone()
    }

    // === Tailnet byte-streams (#132 T1) ===

    /// Open a bidirectional application byte-stream to a connected peer.
    ///
    /// Thin transport wrapper over [`ant_quic::Node::open_bi`]. The identity
    /// gate (verified + trust-accepted + not-revoked) lives in
    /// [`crate::Agent::open_peer_stream`], which is the sole caller —
    /// application code never reaches this without clearing the gate.
    pub(crate) async fn open_bi(
        &self,
        peer_id: &AntPeerId,
    ) -> NetworkResult<(StreamSend, StreamRecv)> {
        let node = self
            .node
            .read()
            .await
            .as_ref()
            .cloned()
            .ok_or_else(|| NetworkError::NodeError("node not initialized".to_string()))?;
        node.open_bi(peer_id)
            .await
            .map_err(|e| NetworkError::NodeError(format!("open_bi: {e}")))
    }

    /// Current transport generation for readiness fencing (QUIC and Sim).
    /// Busy/uninitialized state is distinct from an absent connection, so a
    /// transient read failure cannot clear a live connection's Hello marker.
    /// The outer node read uses try_read; the inner generation lookup briefly
    /// takes the ant-quic lifecycle lock or the Sim fabric lock.
    pub(crate) fn try_connection_generation(&self, peer_id: &AntPeerId) -> Result<Option<u64>, ()> {
        let node = self.node.try_read().map_err(|_| ())?;
        let node = node.as_ref().ok_or(())?;
        Ok(node
            .current_connection_generation(peer_id)
            .filter(|generation| *generation != STALE_GENERATION_SENTINEL))
    }

    /// Test-only: open a raw application byte-stream WITHOUT writing the
    /// protocol prefix. Used by the FIX 1 regression to simulate a peer that
    /// opens a QUIC stream and never sends the prefix (the accept-loop
    /// must not stall on it). Production code uses [`Agent::open_peer_stream`],
    /// which writes the prefix after the identity gate.
    #[doc(hidden)]
    pub async fn open_bi_raw_for_testing(
        &self,
        peer_id: &AntPeerId,
    ) -> NetworkResult<(StreamSend, StreamRecv)> {
        self.open_bi(peer_id).await
    }

    /// Accept the next inbound application byte-stream from any peer.
    ///
    /// Thin transport wrapper over [`ant_quic::Node::accept_bi`]. Yields ONLY
    /// application streams — ant-quic demuxes internal ACK-v2 / MASQUE-relay /
    /// message-transport streams via a reserved prefix before this point, so
    /// the accept loop never surfaces an internal stream. The identity gate +
    /// protocol handshake run in the Agent's single accept loop, the sole
    /// consumer of this method.
    pub(crate) async fn accept_bi(&self) -> NetworkResult<(AntPeerId, StreamSend, StreamRecv)> {
        let node = self
            .node
            .read()
            .await
            .as_ref()
            .cloned()
            .ok_or_else(|| NetworkError::NodeError("node not initialized".to_string()))?;
        node.accept_bi()
            .await
            .map_err(|e| NetworkError::NodeError(format!("accept_bi: {e}")))
    }

    // === Unreliable datagram lane (ADR-0042 c) ===

    /// Get the ant-quic [`P2pLinkConn`] seam for a connected peer's QUIC
    /// connection — the unreliable-datagram surface (`LinkConn::send_datagram` /
    /// `LinkConn::recv_datagrams`) used by the voice audio lane.
    ///
    /// Thin transport wrapper over
    /// `Node::inner_endpoint().get_quic_connection`, mirroring
    /// [`Self::open_bi`]: the identity gate (outbound + inbound posture)
    /// lives in [`crate::Agent::open_peer_datagram_lane`], the sole
    /// caller — application code never reaches this without clearing the
    /// gate.
    ///
    /// # Errors
    ///
    /// [`NetworkError::NodeError`] when the node is not initialized;
    /// [`NetworkError::NotConnected`] when no QUIC connection to
    /// `peer_id` exists.
    pub(crate) async fn peer_link_conn(
        &self,
        peer_id: &AntPeerId,
    ) -> NetworkResult<ant_quic::P2pLinkConn> {
        let node = self
            .node
            .read()
            .await
            .as_ref()
            .cloned()
            .ok_or_else(|| NetworkError::NodeError("node not initialized".to_string()))?;
        let conn = node
            .quic()
            .ok_or(NetworkError::NotConnected(peer_id.0))?
            .inner_endpoint()
            .get_quic_connection(peer_id)
            .map_err(|e| NetworkError::NodeError(format!("get_quic_connection: {e}")))?
            .ok_or(NetworkError::NotConnected(peer_id.0))?;
        let remote_addr = conn.remote_address();
        Ok(ant_quic::P2pLinkConn::new(conn, *peer_id, remote_addr))
    }

    // === Direct Messaging ===

    /// Send a direct message to a connected peer.
    ///
    /// The message is prefixed with the direct message stream type (0x10)
    /// and the sender's agent ID for identification.
    ///
    /// # Arguments
    ///
    /// * `peer_id` - The ant-quic PeerId of the recipient (maps to MachineId).
    /// * `sender_agent_id` - The AgentId of the sender (included in message).
    /// * `payload` - The message payload.
    ///
    /// # Errors
    ///
    /// Returns `NetworkError` if the peer is not connected or send fails.
    pub async fn send_direct(
        &self,
        peer_id: &AntPeerId,
        sender_agent_id: &[u8; 32],
        payload: &[u8],
    ) -> NetworkResult<()> {
        self.send_direct_typed(
            peer_id,
            sender_agent_id,
            DIRECT_MESSAGE_STREAM_TYPE,
            payload,
            BandwidthKind::Direct,
        )
        .await
    }

    /// x0x #1150 (ADR 0107; lifecycle note section 2.7): send ONE direct
    /// message frame (`[0x10][sender_agent_id][payload]`) to `peer_id` on
    /// its CURRENT authenticated connection generation, admitting it at the
    /// stream seam. `admit` runs at most once, synchronously, after
    /// `open_uni` and immediately before `write_all` (ant-quic
    /// `send_on_generation_with_admission`); `false` writes nothing. One
    /// physical exchange: no receive ACK, no retry, no reconnect, no
    /// constrained-transport fallback, and a connection replaced before the
    /// write refuses. The caller resolves and connects the peer first and
    /// bounds this call with its deadline; dropping the future before
    /// `finish()` resets the stream.
    ///
    /// # Errors
    ///
    /// Returns `NetworkError` if there is no live connection generation,
    /// the admission refuses, or the write fails.
    pub(crate) async fn send_direct_pinned<F>(
        &self,
        peer_id: &AntPeerId,
        sender_agent_id: &[u8; 32],
        payload: &[u8],
        admit: F,
    ) -> NetworkResult<()>
    where
        F: FnOnce() -> bool + Send,
    {
        self.write_direct_on_live_generation(peer_id, sender_agent_id, payload, admit)
            .await?;
        self.note_connection_pool_activity(*peer_id).await;
        Ok(())
    }

    /// Send ONE direct message frame to `peer_id` only if it is connected now
    /// (#2879). Like [`Self::send_direct_pinned`] it never dials, retries or
    /// reconnects. It also leaves the connection-pool entry alone, so the send
    /// itself neither refreshes the idle deadline nor evicts another peer.
    ///
    /// # Errors
    ///
    /// Returns `NetworkError` if there is no live connection generation or the
    /// write fails.
    pub(crate) async fn send_direct_live_only(
        &self,
        peer_id: &AntPeerId,
        sender_agent_id: &[u8; 32],
        payload: &[u8],
    ) -> NetworkResult<()> {
        self.write_direct_on_live_generation(peer_id, sender_agent_id, payload, || true)
            .await
    }

    async fn write_direct_on_live_generation<F>(
        &self,
        peer_id: &AntPeerId,
        sender_agent_id: &[u8; 32],
        payload: &[u8],
        admit: F,
    ) -> NetworkResult<()>
    where
        F: FnOnce() -> bool + Send,
    {
        if payload.len() > crate::direct::MAX_DIRECT_QUIC_PAYLOAD_BYTES {
            return Err(NetworkError::PayloadTooLarge {
                size: payload.len(),
                max: crate::direct::MAX_DIRECT_QUIC_PAYLOAD_BYTES,
            });
        }
        if self.strict_plane_gate_blocks_direct(peer_id) {
            return Err(NetworkError::ConnectionFailed(
                PLANE_HELLO_REQUIRED_ERR.to_string(),
            ));
        }
        let mut buf = Vec::with_capacity(1 + 32 + payload.len());
        buf.push(DIRECT_MESSAGE_STREAM_TYPE);
        buf.extend_from_slice(sender_agent_id);
        buf.extend_from_slice(payload);
        // #1964 request 5: the frame is moved into the admission closure, so
        // capture its length for the post-success metering below.
        let counted_bytes = u64::try_from(buf.len()).unwrap_or(u64::MAX);
        let reservation = self
            .upload_cap
            .acquire(UploadClass::BriefWait, counted_bytes)
            .await;
        let node = self.require_node().await?;
        let generation = node
            .current_connection_generation(peer_id)
            .filter(|generation| *generation != STALE_GENERATION_SENTINEL)
            .ok_or_else(|| {
                NetworkError::ConnectionFailed(
                    "no live connection generation for a pinned send".to_string(),
                )
            })?;
        node.send_on_generation_with_admission(peer_id, generation, move |actual| {
            if actual != generation {
                return Err(ant_quic::EndpointError::Connection(
                    "connection generation changed before a pinned send".to_string(),
                ));
            }
            if admit() {
                Ok(buf)
            } else {
                Err(ant_quic::EndpointError::Connection(
                    "pinned send refused at the stream seam".to_string(),
                ))
            }
        })
        .await
        .map_err(|e| NetworkError::ConnectionFailed(format!("pinned send failed: {e}")))?;
        self.bandwidth
            .record_sent(BandwidthKind::Direct, counted_bytes);
        reservation.commit(counted_bytes);
        Ok(())
    }

    /// Send a direct stream framed with an arbitrary application
    /// stream-type byte. The wire format is identical to
    /// [`Self::send_direct`] (`[stream_type][sender_agent_id: 32][payload]`),
    /// except the first byte is parameterised so callers above the DM
    /// layer (X0X-0070b's relay-fallback + relay-side forward path) can
    /// reuse the same connection-pool / push / pool-activity bookkeeping
    /// without duplicating the wire builder.
    ///
    /// `stream_type` MUST NOT collide with reserved values:
    /// gossip uses `0x00`/`0x01`/`0x02`, the DM region uses `0x10` and
    /// upwards. See [`DIRECT_MESSAGE_STREAM_TYPE`] +
    /// [`RELAYED_DM_STREAM_TYPE`].
    ///
    /// `count_as` is the #1964 bandwidth kind the frame is metered under.
    /// It matches the stream type on the two DM paths, except for the
    /// relay-side forward, which exits as `0x10` but is relay work, so its
    /// caller passes [`BandwidthKind::Relay`].
    ///
    /// # Errors
    ///
    /// Returns `NetworkError` if the peer is not connected or send fails.
    pub(crate) async fn send_direct_typed(
        &self,
        peer_id: &AntPeerId,
        sender_agent_id: &[u8; 32],
        stream_type: u8,
        payload: &[u8],
        count_as: BandwidthKind,
    ) -> NetworkResult<()> {
        let upload_class = match count_as {
            BandwidthKind::Relay => UploadClass::HoldBack,
            _ => UploadClass::BriefWait,
        };
        self.send_direct_typed_with_class(
            peer_id,
            sender_agent_id,
            stream_type,
            payload,
            count_as,
            upload_class,
        )
        .await
    }

    pub(crate) async fn send_direct_typed_with_class(
        &self,
        peer_id: &AntPeerId,
        sender_agent_id: &[u8; 32],
        stream_type: u8,
        payload: &[u8],
        count_as: BandwidthKind,
        upload_class: UploadClass,
    ) -> NetworkResult<()> {
        if payload.len() > crate::direct::MAX_DIRECT_QUIC_PAYLOAD_BYTES {
            return Err(NetworkError::PayloadTooLarge {
                size: payload.len(),
                max: crate::direct::MAX_DIRECT_QUIC_PAYLOAD_BYTES,
            });
        }
        let framed_len = u64::try_from(1 + 32 + payload.len()).unwrap_or(u64::MAX);
        let reservation = self.upload_cap.acquire(upload_class, framed_len).await;
        self.get_or_connect_pooled_peer(peer_id).await?;
        if self.strict_plane_gate_blocks_direct(peer_id) {
            return Err(NetworkError::ConnectionFailed(
                PLANE_HELLO_REQUIRED_ERR.to_string(),
            ));
        }

        // Wire format: [stream_type][sender_agent_id: 32 bytes][payload]
        let mut buf = Vec::with_capacity(1 + 32 + payload.len());
        buf.push(stream_type);
        buf.extend_from_slice(sender_agent_id);
        buf.extend_from_slice(payload);

        let node = self.require_node().await?;
        node.send(peer_id, &buf)
            .await
            .map_err(|e| NetworkError::ConnectionFailed(format!("send failed: {}", e)))?;
        let bytes = buf.len() as u64;
        self.bandwidth.record_sent(count_as, bytes);
        reservation.commit(bytes);
        self.note_connection_pool_activity(*peer_id).await;

        debug!(
            "[1/6 network] send_direct_typed: stream_type=0x{:02x} {} bytes to peer {:?}",
            stream_type,
            payload.len(),
            peer_id
        );

        Ok(())
    }

    /// Receive the next direct message.
    ///
    /// Blocks until a direct message is received. Returns the sender's
    /// MachineId (as ant-quic PeerId) and the raw payload (including
    /// the sender's AgentId prefix).
    ///
    /// # Returns
    ///
    /// Tuple of (sender_peer_id, payload_with_agent_id).
    pub async fn recv_direct(&self) -> Option<(AntPeerId, Bytes)> {
        self.recv_direct_with_ingress()
            .await
            .map(|(peer, payload, _)| (peer, payload))
    }

    /// Preserve relay provenance for recovery routing in the raw listener.
    pub(crate) async fn recv_direct_with_ingress(&self) -> Option<DirectEvent> {
        self.direct_rx.lock().await.recv().await
    }

    /// Receive the next inbound [`crate::peer_relay::RelayedDm`].
    ///
    /// Blocks until a relayed DM arrives. Returns:
    ///
    /// * `relay_peer_id` - the ant-quic PeerId of the *relay* that
    ///   forwarded this packet (equals the relay's MachineId).
    /// * `relay_sender_agent_id` - the AgentId carried in the wire
    ///   prefix (also the relay's identity; mirrors the direct-DM
    ///   prefix shape).
    /// * `relayed` - the typed envelope. The *original* sender is
    ///   inside `relayed.header.sender_agent_id`, signed by
    ///   `relayed.header.sender_public_key`.
    ///
    /// X0X-0070b: paired with [`RELAYED_DM_STREAM_TYPE`] in the internal
    /// receiver task.
    pub async fn recv_relayed_dm(&self) -> Option<RelayedDmEvent> {
        let mut rx = self.relayed_dm_rx.lock().await;
        rx.recv().await
    }

    pub(crate) fn plane_admitted_notifier(&self) -> Arc<tokio::sync::Notify> {
        Arc::clone(&self.plane_admitted_notify)
    }

    /// Receive the next inbound bounded revocation-sync control payload.
    pub(crate) async fn recv_revocation_sync(&self) -> Option<RevocationSyncEvent> {
        self.revocation_sync_rx.lock().await.recv().await
    }

    /// Send a bounded revocation-sync control frame on an existing plane-admitted link.
    /// Never dials or refreshes connection-pool idle eviction.
    pub(crate) async fn send_revocation_sync(
        &self,
        peer_id: &AntPeerId,
        generation: Option<u64>,
        body: &[u8],
    ) -> NetworkResult<()> {
        let total_len = 1usize.saturating_add(body.len());
        if body.is_empty() || total_len > MAX_REVOCATION_SYNC_FRAME_BYTES {
            return Err(NetworkError::PayloadTooLarge {
                size: total_len,
                max: MAX_REVOCATION_SYNC_FRAME_BYTES,
            });
        }
        if self.is_reconnect_suppressed(peer_id.0)
            || !self.plane_gate_allows(peer_id)
            || self.seed_pin_rejected_session(peer_id).await
        {
            return Err(NetworkError::ConnectionFailed(
                "peer not admitted to gossip plane for revocation sync".to_string(),
            ));
        }
        let mut buf = Vec::with_capacity(total_len);
        buf.push(REVOCATION_SYNC_STREAM_TYPE);
        buf.extend_from_slice(body);
        let counted_bytes = u64::try_from(buf.len()).unwrap_or(u64::MAX);
        let reservation = self
            .upload_cap
            .acquire(UploadClass::BriefWait, counted_bytes)
            .await;
        let node = self.require_node().await?;
        let send_res = match generation.filter(|g| *g != STALE_GENERATION_SENTINEL) {
            Some(conn_gen) => node.send_on_generation(peer_id, conn_gen, &buf).await,
            None => node.send(peer_id, &buf).await,
        };
        send_res
            .map_err(|e| NetworkError::ConnectionFailed(format!("revocation sync send: {e}")))?;
        self.bandwidth
            .record_sent(BandwidthKind::Other, counted_bytes);
        reservation.commit(counted_bytes);
        Ok(())
    }

    /// Test-only handle to the inbound RelayedDm channel - lets a test
    /// push a synthetic envelope as if it had arrived from the wire
    /// demuxer, exercising the [`crate::Agent`]'s relay-DM listener loop
    /// without a second [`NetworkNode`] over QUIC.
    ///
    /// Compiled unconditionally (not `#[cfg(test)]`) because the
    /// out-of-crate integration test seam
    /// [`crate::Agent::push_relayed_dm_for_testing`] routes through it;
    /// `#[doc(hidden)]` keeps it out of the public API surface.
    #[doc(hidden)]
    pub(crate) fn test_relayed_dm_sender(&self) -> mpsc::Sender<RelayedDmEvent> {
        self.relayed_dm_tx.clone()
    }

    /// X0X-0070b: inject an inbound direct-DM payload onto the same
    /// channel that the internal receiver task feeds.
    ///
    /// Used by the relay-DM handler's `DeliverLocally` arm to make a
    /// relayed envelope land on the canonical direct-DM listener
    /// with relay provenance retained for evidence recovery. The synthesized
    /// origin machine is not a transport-authenticated routing hint.
    /// `peer_id` should be the *original* sender's MachineId-as-PeerId
    /// (synthesised from `relayed.inner.sender_machine_id`); `payload`
    /// must follow the existing wire shape
    /// `[sender_agent_id: 32][application_bytes]` so the listener's
    /// own AgentId-prefix parse at the consumer site (see
    /// `crate::Agent`'s direct listener task) succeeds unchanged.
    ///
    /// # Errors
    ///
    /// Returns [`NetworkError::ConnectionFailed`] if the internal
    /// `direct_tx` channel is closed (listener gone).
    pub(crate) async fn inject_inbound_direct(
        &self,
        peer_id: AntPeerId,
        payload: Bytes,
    ) -> NetworkResult<()> {
        warn_forward_channel_pressure(&self.direct_tx, peer_id, None, "direct_tx (relay-inject)");
        self.direct_tx
            .send((peer_id, payload, DirectIngress::Relay))
            .await
            .map_err(|e| NetworkError::ConnectionFailed(format!("inject direct: {e}")))
    }

    async fn receive_from_gossip_channel_with_session(
        rx: &Arc<tokio::sync::Mutex<mpsc::Receiver<GossipPayload>>>,
        diagnostics: &RecvPumpDiagnostics,
        stream_type: GossipStreamType,
        stream_name: &'static str,
    ) -> anyhow::Result<(GossipPeerId, Bytes, Option<AuthenticatedSession>)> {
        let mut rx = rx.lock().await;
        let payload = rx
            .recv()
            .await
            .ok_or_else(|| anyhow::anyhow!("{stream_name} receive channel closed"))?;
        diagnostics.record_dequeued(stream_type, payload.enqueued_at.elapsed());
        let peer = ant_to_gossip_peer_id(&payload.peer_id);
        // A token whose peer differs from the dequeued frame's peer is not
        // provenance for this frame; drop it rather than relabel.
        let session = payload.session.filter(|session| session.peer == peer);
        Ok((peer, payload.data, session))
    }

    async fn receive_from_gossip_channel(
        rx: &Arc<tokio::sync::Mutex<mpsc::Receiver<GossipPayload>>>,
        diagnostics: &RecvPumpDiagnostics,
        stream_type: GossipStreamType,
        stream_name: &'static str,
    ) -> anyhow::Result<(GossipPeerId, Bytes)> {
        let (peer, data, _session) = Self::receive_from_gossip_channel_with_session(
            rx,
            diagnostics,
            stream_type,
            stream_name,
        )
        .await?;
        Ok((peer, data))
    }

    /// Receive the next PubSub gossip message from the dedicated PubSub queue.
    pub async fn receive_pubsub_message(&self) -> anyhow::Result<(GossipPeerId, Bytes)> {
        Self::receive_from_gossip_channel(
            &self.recv_pubsub_rx,
            self.recv_pump_diagnostics.as_ref(),
            GossipStreamType::PubSub,
            "PubSub",
        )
        .await
    }

    /// Receive the next PubSub gossip message together with the SG session
    /// token stamped from its source ant connection at the receive boundary.
    ///
    /// The token is carried from enqueue time — never re-derived here — so
    /// frames queued before a reconnect keep their original (by then no
    /// longer current) provenance, which SG's authenticated dispatcher
    /// refuses. Returns `None` for frames whose provenance was constrained,
    /// unknown, or evicted.
    pub async fn receive_pubsub_message_with_session(
        &self,
    ) -> anyhow::Result<(GossipPeerId, Bytes, Option<AuthenticatedSession>)> {
        Self::receive_from_gossip_channel_with_session(
            &self.recv_pubsub_rx,
            self.recv_pump_diagnostics.as_ref(),
            GossipStreamType::PubSub,
            "PubSub",
        )
        .await
    }

    /// Receive the next Membership gossip message from the dedicated Membership queue.
    pub async fn receive_membership_message(&self) -> anyhow::Result<(GossipPeerId, Bytes)> {
        Self::receive_from_gossip_channel(
            &self.recv_membership_rx,
            self.recv_pump_diagnostics.as_ref(),
            GossipStreamType::Membership,
            "Membership",
        )
        .await
    }

    /// Receive the next Bulk gossip message from the dedicated Bulk queue.
    pub async fn receive_bulk_message(&self) -> anyhow::Result<(GossipPeerId, Bytes)> {
        Self::receive_from_gossip_channel(
            &self.recv_bulk_rx,
            self.recv_pump_diagnostics.as_ref(),
            GossipStreamType::Bulk,
            "Bulk",
        )
        .await
    }

    /// The receive pump's shared TopicId→priority slot (#810). The receiver
    /// task captures this handle at spawn; the gossip runtime fills the slot
    /// afterwards, and the pump reads it lazily per pressured frame.
    #[cfg(test)]
    fn pubsub_topic_priority_slot(&self) -> Arc<OnceLock<PubsubTopicPriorityResolver>> {
        Arc::clone(&self.pubsub_topic_priority)
    }

    /// The resolver handle the receiver PUMP captures at spawn (#810).
    /// Extracted as the single capture site so the wiring test observes the
    /// pump's actual handle — reintroducing a spawn-time snapshot here (the
    /// original #830 blocker) disconnects the pump from the runtime wiring
    /// and fails that test.
    fn receiver_topic_priority_handle(
        slot: &Arc<OnceLock<PubsubTopicPriorityResolver>>,
    ) -> Arc<OnceLock<PubsubTopicPriorityResolver>> {
        Arc::clone(slot)
    }

    /// Install the #810 TopicId→priority resolver consulted by the receive
    /// pump before it proactively sheds a recoverable PubSub control frame.
    /// One-shot: the first resolver wins and later installs are ignored, so
    /// test doubles cannot silently replace the production wiring.
    pub(crate) fn set_pubsub_topic_priority_resolver(
        &self,
        resolver: PubsubTopicPriorityResolver,
    ) -> bool {
        self.pubsub_topic_priority.set(resolver).is_ok()
    }

    /// Spawn background receiver task that parses gossip stream types.
    ///
    /// This task continuously receives messages from ant-quic, parses the
    /// stream type from the first byte, and forwards parsed messages to:
    /// - Direct message channel (for 0x10 direct messages)
    /// - Gossip transport channel (for 0x00, 0x01, 0x02 gossip messages)
    fn spawn_receiver(&self) -> tokio::task::JoinHandle<()> {
        let node = Arc::clone(&self.node);
        let authenticated_sessions = Arc::clone(&self.authenticated_sessions);
        let session_registry_cap = self.session_registry_cap();
        let recv_pubsub_tx = self.recv_pubsub_tx.clone();
        let recv_membership_tx = self.recv_membership_tx.clone();
        let pubsub_topic_priority =
            Self::receiver_topic_priority_handle(&self.pubsub_topic_priority);
        #[cfg(test)]
        {
            let _ = self
                .receiver_captured_priority
                .set(Arc::clone(&pubsub_topic_priority));
        }
        let recv_bulk_tx = self.recv_bulk_tx.clone();
        let recv_pump_diagnostics = Arc::clone(&self.recv_pump_diagnostics);
        // #378 fix D: DM classes go through lossless spill forwarders so the
        // global pump never blocks on their bounded consumer channels.
        let direct_spill =
            DmSpillForwarder::spawn(self.direct_tx.clone(), "direct_tx", DM_SPILL_MAX_BYTES);
        let relayed_spill = DmSpillForwarder::spawn(
            self.relayed_dm_tx.clone(),
            "relayed_dm_tx",
            DM_SPILL_MAX_BYTES,
        );
        // Clone of the node for the plane-hello arm + plane gate (issue
        // #206). The task is aborted before `shutdown` drops the ant-quic
        // node, so the clone cannot outlive the transport.
        let plane_node = self.clone();

        tokio::spawn(async move {
            debug!("NetworkNode receiver task started");

            loop {
                let node_handle = node.read().await.as_ref().cloned();
                let node_ref = match node_handle.as_ref() {
                    Some(n) => n,
                    None => {
                        debug!("Node not initialized, receiver stopping");
                        break;
                    }
                };

                let recv_result = node_ref.recv_with_generation().await;
                // #1112 (round 11): while the frame's source generation is
                // the peer's CURRENT one, remember the address that
                // generation lives on — the evidence the frame guard needs
                // if the frame is queued and the session closes before
                // dispatch. Gated on a populated pin table: nothing to
                // evaluate while no address is pinned. Done before the
                // handle drop: the session lookups need the endpoint.
                if let Ok((peer_id, source_generation, _)) = &recv_result {
                    if !dial_pin_table().is_empty()
                        && node_ref.current_connection_generation(peer_id)
                            == Some(*source_generation)
                    {
                        if let Some(addr) = node_ref
                            .session_connection(peer_id)
                            .and_then(|conn| conn.remote_address())
                        {
                            // Round 16: re-verify after the address read —
                            // a replacement between the two reads would
                            // describe a different connection.
                            if node_ref.current_connection_generation(peer_id)
                                == Some(*source_generation)
                            {
                                plane_node.note_session_address(*peer_id, *source_generation, addr);
                            }
                        }
                    }
                }
                // A cheap clone for the frame guard below; the read guard
                // itself is released before any channel backpressure
                // (shutdown aborts this task, so the clone cannot outlive
                // the endpoint).
                let guard_node = node_ref.clone();
                drop(node_handle);

                match recv_result {
                    Ok((peer_id, source_generation, data)) => {
                        if data.is_empty() {
                            continue;
                        }

                        // Parse stream type from first byte (safe: data is non-empty)
                        let type_byte = data[0];

                        // #1964 request 5: meter every inbound frame at the
                        // wire edge, before any gate or parse can drop it —
                        // the bytes reached the interface whatever happens
                        // next. `plane_node` shares the sender-side meter
                        // (Arc field on the Clone).
                        plane_node.bandwidth.record_received(
                            bandwidth_kind_from_type_byte(type_byte),
                            data.len() as u64,
                        );

                        // Handle direct messages separately (0x10)
                        if type_byte == DIRECT_MESSAGE_STREAM_TYPE {
                            if plane_node.strict_plane_gate_blocks_direct(&peer_id) {
                                tracing::debug!(
                                    target: "x0x::connect",
                                    peer_id_prefix = %hex_prefix(&peer_id.0, 4),
                                    "dropping direct message from peer pending plane hello under require_plane_hello (issue #2528)"
                                );
                                continue;
                            }
                            // Direct message: forward to direct channel (includes full payload with sender AgentId)
                            let payload = Bytes::copy_from_slice(&data[1..]);

                            // Sanity bound only: ant-quic's 4 MiB stream read limit
                            // applies first. The +32 is the AgentId prefix.
                            if payload.len() > crate::direct::MAX_DIRECT_PAYLOAD_SIZE + 32 {
                                warn!(
                                    "[1/6 network] dropping oversized direct message: {} bytes from peer {:?} (max: {})",
                                    payload.len(),
                                    peer_id,
                                    crate::direct::MAX_DIRECT_PAYLOAD_SIZE + 32
                                );
                                continue;
                            }

                            debug!(
                                "[1/6 network] recv direct: {} bytes from peer {:?}",
                                payload.len(),
                                peer_id
                            );
                            let size = payload.len();
                            if !direct_spill
                                .forward((peer_id, payload, DirectIngress::Transport), size)
                            {
                                error!("Failed to forward direct message: spill forwarder closed");
                                break;
                            }
                            continue;
                        }

                        // X0X-0070b: inbound RelayedDm. Wire format mirrors
                        // direct-DM at the framing layer:
                        //   [0x11][relay_sender_agent_id: 32][postcard(RelayedDm)]
                        // The 32-byte prefix is the *relay's* AgentId (the peer
                        // that forwarded this packet to us - same identity the
                        // QUIC peer carries); the *original* sender's identity
                        // is inside `relayed.header.sender_agent_id` and is
                        // trust-anchored by the header's ML-DSA-65 signature.
                        // We pre-parse here so spawn_receiver remains the single
                        // wire-validation site; downstream sees a typed value.
                        if type_byte == RELAYED_DM_STREAM_TYPE {
                            if plane_node.strict_plane_gate_blocks_direct(&peer_id) {
                                tracing::debug!(
                                    target: "x0x::connect",
                                    peer_id_prefix = %hex_prefix(&peer_id.0, 4),
                                    "dropping RelayedDm from peer pending plane hello under require_plane_hello (issue #2528)"
                                );
                                continue;
                            }
                            if data.len() < 1 + 32 {
                                warn!(
                                    "[1/6 network] dropping undersized RelayedDm frame: {} bytes from peer {:?}",
                                    data.len(),
                                    peer_id,
                                );
                                continue;
                            }
                            // Bound the on-wire size to prevent memory blow-up
                            // on hostile peers. Inner DmEnvelope is already
                            // capped by `MAX_DIRECT_PAYLOAD_SIZE`; the +32 +
                            // 8 KiB allowance covers the relay prefix plus the
                            // RelayHeader (ML-DSA-65 pubkey 1952 + signature
                            // 3293 + dst/sender agent ids + timestamps +
                            // #437 inner_digest 32 fits comfortably under
                            // 8 KiB).
                            if data.len() > crate::direct::MAX_DIRECT_PAYLOAD_SIZE + 32 + 8 * 1024 {
                                warn!(
                                    "[1/6 network] dropping oversized RelayedDm: {} bytes from peer {:?} (max: {})",
                                    data.len(),
                                    peer_id,
                                    crate::direct::MAX_DIRECT_PAYLOAD_SIZE + 32 + 8 * 1024,
                                );
                                continue;
                            }
                            let mut relay_sender_agent_id = [0u8; 32];
                            relay_sender_agent_id.copy_from_slice(&data[1..33]);
                            let body = &data[33..];
                            // #437: two-stage decode — v2 (digest-bound)
                            // first, then the byte-exact v1 legacy shape,
                            // so pre-#437 senders' frames still parse.
                            let relayed = match crate::peer_relay::RelayedDm::from_postcard(body) {
                                Ok(r) => r,
                                Err(e) => {
                                    warn!(
                                        "[1/6 network] dropping malformed RelayedDm ({} body bytes) from peer {:?}: {}",
                                        body.len(),
                                        peer_id,
                                        e,
                                    );
                                    continue;
                                }
                            };
                            debug!(
                                "[1/6 network] recv RelayedDm: {} body bytes from peer {:?} (relay agent {})",
                                body.len(),
                                peer_id,
                                hex_prefix(&relay_sender_agent_id, 4),
                            );
                            let size = data.len();
                            if !relayed_spill
                                .forward((peer_id, relay_sender_agent_id, relayed), size)
                            {
                                error!("Failed to forward RelayedDm: spill forwarder closed");
                                break;
                            }
                            continue;
                        }

                        // Issue #206: plane hello handshake.
                        //   [0x20][len: u8][plane_id: len bytes UTF-8]
                        // A matching hello clears the peer for gossip; a
                        // mismatched hello refuses it (disconnect +
                        // tombstone). Malformed frames are dropped without
                        // penalty — the peer simply stays pending.
                        if type_byte == PLANE_HELLO_STREAM_TYPE {
                            let len = data.get(1).map(|b| usize::from(*b));
                            let plane_bytes = len.and_then(|n| data.get(2..2 + n));
                            match plane_bytes.and_then(|b| std::str::from_utf8(b).ok()) {
                                Some(their_plane) if validate_plane_id(their_plane).is_ok() => {
                                    plane_node.plane_handle_hello(peer_id, their_plane).await;
                                }
                                _ => {
                                    warn!(
                                        "[1/6 network] dropping malformed plane hello: {} bytes from peer {:?}",
                                        data.len(),
                                        peer_id,
                                    );
                                }
                            }
                            continue;
                        }

                        let is_plane_gated = GossipStreamType::from_byte(type_byte).is_some()
                            || type_byte == REVOCATION_SYNC_STREAM_TYPE;

                        // Issue #292 invariant B + #1112: a suppressed
                        // peer's gossip frames are not answered, and a
                        // frame off a seed-pin-rejected session is not
                        // admitted either — by the CURRENT session, or by
                        // the frame's SOURCE generation (round 10), which
                        // outlives the rejected connection's close: frames
                        // queued before the close drain after it and must
                        // not reach the gossip plane. Checked BEFORE the
                        // plane gate so a suppressed peer never seeds plane
                        // state. (DM bytes (0x10/0x11) above stay out of
                        // #206/#292 gossip-plane scope unless
                        // `require_plane_hello` is enabled for issue #2528.)
                        if is_plane_gated
                            && (plane_node.is_reconnect_suppressed(peer_id.0)
                                || plane_node.seed_pin_rejects_frame(
                                    &guard_node,
                                    &peer_id,
                                    source_generation,
                                )
                                || plane_node.seed_pin_rejected_session(&peer_id).await)
                        {
                            tracing::warn!(
                                target: "x0x::connect",
                                origin = "recv",
                                peer_id_prefix = %hex_prefix(&peer_id.0, 4),
                                "dropping gossip frame from reconnect-suppressed or seed-pin-rejected session (issues #292/#1112)"
                            );
                            #[cfg(test)]
                            if let Some(probe) = plane_node
                                .suppressed_inbound_probe
                                .lock()
                                .unwrap()
                                .as_mut()
                                .filter(|probe| {
                                    probe.peer == peer_id && probe.frame.as_ref() == data.as_slice()
                                })
                            {
                                if let Some(dropped) = probe.dropped.take() {
                                    let _ = dropped.send(());
                                }
                            }
                            continue;
                        }

                        // Issue #206: gossip-plane gate. Peers that are not
                        // plane-cleared (hello outstanding, legacy grace not
                        // yet elapsed) may not carry gossip traffic in either
                        // direction — this is what stops a cross-plane mDNS
                        // auto-connect from contaminating revocation sets and
                        // CRDT state during the handshake window.
                        //
                        // Note: by default the DM bytes (0x10/0x11) above
                        // bypass this gate — the DM plane is authenticated
                        // agent-to-agent traffic, out of #206's gossip-plane
                        // scope. When `require_plane_hello = true` (issue
                        // #2528), DM bytes are also gated until cleared (see
                        // docs/trust-and-connectivity.md).
                        if is_plane_gated && !plane_node.plane_gate_allows(&peer_id) {
                            continue;
                        }

                        if type_byte == REVOCATION_SYNC_STREAM_TYPE {
                            if source_generation == STALE_GENERATION_SENTINEL
                                || data.len() <= 1
                                || data.len() > MAX_REVOCATION_SYNC_FRAME_BYTES
                            {
                                continue;
                            }
                            let body = Bytes::copy_from_slice(&data[1..]);
                            let _ = plane_node.revocation_sync_tx.try_send((
                                peer_id,
                                source_generation,
                                body,
                            ));
                            continue;
                        }

                        // Handle gossip messages (0x00, 0x01, 0x02)
                        let stream_type = match GossipStreamType::from_byte(type_byte) {
                            Some(st) => st,
                            None => {
                                warn!("Unknown stream type byte: {}", type_byte);
                                continue;
                            }
                        };

                        // Extract payload (everything after the type byte)
                        let payload = Bytes::copy_from_slice(&data[1..]);

                        debug!(
                            "[1/6 network] recv: {} bytes ({:?}) from peer {:?}",
                            data.len() - 1,
                            stream_type,
                            peer_id
                        );

                        // Stamp receive provenance *before* enqueue. The
                        // frame's ant source generation (from
                        // `recv_with_generation`) must still be the peer's
                        // current generation both before and after registry
                        // resolution; a reconnect in that window, sentinel
                        // (constrained/pre-auth) provenance, or an
                        // unknown/evicted registry entry all yield `None` —
                        // the dequeued frame is never relabelled with a
                        // later connection's identity. Only PubSub consumes
                        // the token; Membership/Bulk keep the legacy
                        // three-tuple projection.
                        let session = {
                            let guard = node.read().await;
                            match guard.as_ref() {
                                Some(n) => {
                                    let before = n.current_connection_generation(&peer_id);
                                    let registered =
                                        source_generation_matches(source_generation, before)
                                            .then(|| {
                                                Self::current_session_for_peer(
                                                    n,
                                                    &authenticated_sessions,
                                                    session_registry_cap,
                                                    &peer_id,
                                                )
                                            })
                                            .flatten();
                                    let after = n.current_connection_generation(&peer_id);
                                    stamped_receive_session(
                                        source_generation,
                                        before,
                                        registered,
                                        after,
                                    )
                                }
                                None => None,
                            }
                        };

                        let forward_result = match stream_type {
                            GossipStreamType::PubSub => {
                                forward_gossip_payload(
                                    &recv_pubsub_tx,
                                    peer_id,
                                    stream_type,
                                    payload,
                                    session,
                                    "recv_pubsub_tx",
                                    recv_pump_diagnostics.as_ref(),
                                    Some(&pubsub_topic_priority),
                                )
                                .await
                            }
                            GossipStreamType::Membership => {
                                forward_gossip_payload(
                                    &recv_membership_tx,
                                    peer_id,
                                    stream_type,
                                    payload,
                                    None,
                                    "recv_membership_tx",
                                    recv_pump_diagnostics.as_ref(),
                                    None,
                                )
                                .await
                            }
                            GossipStreamType::Bulk => {
                                forward_gossip_payload(
                                    &recv_bulk_tx,
                                    peer_id,
                                    stream_type,
                                    payload,
                                    None,
                                    "recv_bulk_tx",
                                    recv_pump_diagnostics.as_ref(),
                                    None,
                                )
                                .await
                            }
                        };

                        match forward_result {
                            Ok(ForwardGossipOutcome::Enqueued) => {}
                            Ok(ForwardGossipOutcome::DroppedFull | ForwardGossipOutcome::Shed) => {
                                continue
                            }
                            Err(e) => {
                                error!("Failed to forward gossip message: {}", e);
                                break;
                            }
                        }
                    }
                    Err(e) => {
                        debug!("Receive error: {}", e);
                    }
                }
            }

            debug!("NetworkNode receiver task stopped");
        })
    }

    /// #1112 (round 12): always-on lifecycle watcher that ledgers every
    /// ESTABLISHED and REPLACED connection generation with its session
    /// address. This is the source-session evidence that survives a
    /// connection closing BEFORE the receive pump ever sees one of its
    /// frames — including ant-quic-internal connections, which never pass
    /// an x0x seam. A broadcast lag is fine: the seams, the accept loop
    /// and the pump ledger as well; a missed event only narrows the
    /// evidence window. Skips the ledger while the pin table is empty.
    /// Also keeps [`LinkedPeers`] current and ends dead-peer backoff.
    fn spawn_session_ledger_watcher(&self) -> tokio::task::JoinHandle<()> {
        let node = Arc::clone(&self.node);
        let ledger = Arc::clone(&self.session_addr_ledger);
        let dead_peer_backoff = Arc::clone(&self.dead_peer_backoff);
        let linked_peers = Arc::clone(&self.linked_peers);
        let reconnect_suppressions = Arc::clone(&self.reconnect_suppressions);
        let inbound_allowlist = self.config.inbound_allowlist.clone();
        tokio::spawn(async move {
            let mut lifecycle = {
                let guard = node.read().await;
                guard.as_ref().map(|link| link.subscribe_all_peer_events())
            };
            let Some(lifecycle) = lifecycle.as_mut() else {
                return;
            };
            loop {
                // The EVENT's generation, not the current one (round 13):
                // by the time this task runs, a newer connection may have
                // replaced the established one. A broadcast lag only
                // narrows the evidence window — keep listening.
                let received = lifecycle.recv().await;
                let Some(link) = node.read().await.as_ref().cloned() else {
                    break;
                };
                let event = match received {
                    Ok(event) => event,
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        linked_peers
                            .retain(|peer| link.current_connection_generation(peer).is_some());
                        for conn in link.connected_peers().await {
                            let peer = conn.peer_id;
                            let Some(generation) = link.current_connection_generation(&peer) else {
                                continue;
                            };
                            let Some(addr) = link
                                .session_connection(&peer)
                                .and_then(|session| session.remote_address())
                            else {
                                continue;
                            };
                            if link.current_connection_generation(&peer) != Some(generation) {
                                continue;
                            }
                            let allowlist_refused =
                                !allowlist_permits_peer(&inbound_allowlist, &peer.0);
                            let refused = peer == link.peer_id()
                                || reconnect_suppression_is_live(&reconnect_suppressions, peer.0)
                                || seed_pin_mismatch_at(addr, peer.0)
                                || allowlist_refused;
                            if !refused {
                                linked_peers.insert_live(peer, |p| {
                                    link.current_connection_generation(p).is_some()
                                });
                                note_peer_contact(&dead_peer_backoff, &peer.0);
                            }
                        }
                        continue;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                };
                // Round 16: a connection's FIRST registration emits
                // `Established`; subsequent registrations (promoted or
                // re-dialled connections) emit `Replaced` with the NEW
                // generation — ledger both, or a replacement can lose its
                // source-address evidence even when the watcher processes
                // every event.
                let (peer, generation) = match event {
                    (peer, ant_quic::PeerLifecycleEvent::Established { generation }) => {
                        (peer, generation)
                    }
                    (peer, ant_quic::PeerLifecycleEvent::Replaced { new_generation, .. }) => {
                        (peer, new_generation)
                    }
                    (peer, ant_quic::PeerLifecycleEvent::Closed { .. }) => {
                        if link.current_connection_generation(&peer).is_none() {
                            linked_peers.remove(&peer);
                        }
                        continue;
                    }
                    _ => continue,
                };
                // Round 14-15: only ledger and admit while the event's
                // generation is the current one, and RE-CHECK after the
                // address read — a replacement landing between the two reads
                // would describe a different connection than the event's.
                // Fail closed when the connection already closed (e.g. a
                // seed-pin or identity mismatch disconnected by the dialer or
                // accept loop) so refused connections never enter
                // `linked_peers` or clear dead-peer backoff.
                if link.current_connection_generation(&peer) != Some(generation) {
                    continue;
                }
                let Some(addr) = link
                    .session_connection(&peer)
                    .and_then(|conn| conn.remote_address())
                else {
                    continue;
                };
                if link.current_connection_generation(&peer) != Some(generation) {
                    continue;
                }
                if !dial_pin_table().is_empty() {
                    note_session_address_in(&ledger, peer, generation, addr);
                }
                let allowlist_refused = !allowlist_permits_peer(&inbound_allowlist, &peer.0);
                let refused = peer == link.peer_id()
                    || reconnect_suppression_is_live(&reconnect_suppressions, peer.0)
                    || seed_pin_mismatch_at(addr, peer.0)
                    || allowlist_refused;
                if !refused {
                    linked_peers
                        .insert_live(peer, |p| link.current_connection_generation(p).is_some());
                    note_peer_contact(&dead_peer_backoff, &peer.0);
                }
            }
        })
    }

    /// Spawn a background task that accepts inbound connections.
    ///
    /// Without this, only outbound connections (initiated by `connect_addr`)
    /// are registered in `connected_peers`. Inbound peers would complete the
    /// QUIC handshake but never have a reader task spawned, so `recv()` would
    /// never deliver their data.
    fn spawn_accept_loop(&self) -> tokio::task::JoinHandle<()> {
        let node = Arc::clone(&self.node);
        let event_sender = self.event_sender.clone();
        let bootstrap_cache = self.bootstrap_cache.clone();
        let reconnect_suppressions = Arc::clone(&self.reconnect_suppressions);
        let last_disconnect_reasons = Arc::clone(&self.last_disconnect_reasons);
        let feeler_probe_closes = Arc::clone(&self.feeler_probe_closes);
        let connection_pool = Arc::clone(&self.connection_pool);
        let inbound_allowlist = self.config.inbound_allowlist.clone();
        let session_addr_ledger = Arc::clone(&self.session_addr_ledger);
        let seed_pin_rejections = Arc::clone(&self.seed_pin_rejections);
        let dead_peer_backoff = Arc::clone(&self.dead_peer_backoff);
        let linked_peers = Arc::clone(&self.linked_peers);
        #[cfg(test)]
        let test_seed_pin_rejection_ttl = Arc::clone(&self.test_seed_pin_rejection_ttl);
        #[cfg(test)]
        let suppressed_inbound_probe = Arc::clone(&self.suppressed_inbound_probe);

        tokio::spawn(async move {
            debug!("NetworkNode accept loop started");

            loop {
                let node_handle = node.read().await.as_ref().cloned();
                let node_ref = match node_handle.as_ref() {
                    Some(n) => n,
                    None => {
                        debug!("Node not initialized, accept loop stopping");
                        break;
                    }
                };

                #[cfg(test)]
                let forced_none = match ACCEPT_NONE_PROBE.lock() {
                    Ok(mut probe)
                        if probe
                            .as_ref()
                            .is_some_and(|armed| *armed == node_ref.peer_id().0) =>
                    {
                        *probe = None;
                        true
                    }
                    _ => false,
                };
                #[cfg(not(test))]
                let forced_none = false;
                let accepted = if forced_none {
                    None
                } else {
                    node_ref.accept().await
                };
                match accepted {
                    Some(peer_conn) => {
                        // Reject peers not in inbound allowlist (when configured)
                        if !allowlist_permits_peer(&inbound_allowlist, &peer_conn.peer_id.0) {
                            tracing::warn!(
                                "SECURITY: Rejecting inbound connection from non-allowlisted peer {:?}",
                                peer_conn.peer_id
                            );
                            if let Err(e) = node_ref.disconnect(&peer_conn.peer_id).await {
                                debug!(
                                    "disconnect of non-allowlisted inbound peer {:?} failed: {}",
                                    peer_conn.peer_id, e
                                );
                            }
                            continue;
                        }

                        // Reject peers carrying a live reconnect-suppression
                        // tombstone. ant-quic's symmetric transport can
                        // reverse-open a connection back to us immediately
                        // after we closed ours (observed as the #228 CI
                        // flake: a policy-rejected peer reappearing inside
                        // the backoff window), and a revoked/evicted peer can
                        // simply dial back in. ant-quic registers the inbound
                        // connection inside `accept()` before x0x can gate,
                        // so the last x0x-controlled point is right here:
                        // close it immediately — without recording cache
                        // success, emitting `PeerConnected`, touching the
                        // connection pool, or touching the tombstone itself
                        // (`Node::disconnect` maps to a plain transport close
                        // and never mutates x0x suppressions). Issue #292
                        // invariant D: this transient transport winner is
                        // invisible to admission via `peer_admission`
                        // (invariant A) and must never call
                        // `suppress_reconnect` (invariant F).
                        //
                        // The gate is not a single check at `accept()`
                        // return. Cache bookkeeping awaits below, and a
                        // concurrent `PolicyRejection` can set the
                        // tombstone in that window (the original session's
                        // inbound accept yielding before the close). Every
                        // admission side-effect re-checks; `PeerConnected`
                        // and pool `note_activity` run while still holding
                        // the suppression map so the tombstone cannot land
                        // between the final check and either side-effect.
                        if reconnect_suppression_is_live(
                            reconnect_suppressions.as_ref(),
                            peer_conn.peer_id.0,
                        ) {
                            close_suppressed_inbound(
                                node_ref,
                                &peer_conn.peer_id,
                                #[cfg(test)]
                                &suppressed_inbound_probe,
                            )
                            .await;
                            continue;
                        }

                        tracing::info!(
                            "Accepted inbound connection from peer {:?} at {:?}",
                            peer_conn.peer_id,
                            peer_conn.remote_addr
                        );
                        let addr = match peer_conn.remote_addr {
                            ant_quic::TransportAddr::Udp(addr) => Some(addr),
                            _ => None,
                        };
                        // #1112 (round 11, validated rounds 16-17):
                        // inbound connections never pass the dial seam —
                        // leave source-session evidence for the frame
                        // guard, but only when the generation read on
                        // BOTH sides of the address read agrees (a
                        // replacement in between would mis-attribute).
                        if let Some(addr) = addr {
                            let before = node_ref.current_connection_generation(&peer_conn.peer_id);
                            let still_on_accepted = node_ref
                                .session_connection(&peer_conn.peer_id)
                                .and_then(|conn| conn.remote_address())
                                .is_some_and(|current| {
                                    normalize_v4_mapped_addr(current)
                                        == normalize_v4_mapped_addr(addr)
                                });
                            let after = node_ref.current_connection_generation(&peer_conn.peer_id);
                            if still_on_accepted && before.is_some() && before == after {
                                note_session_address_in(
                                    &session_addr_ledger,
                                    peer_conn.peer_id,
                                    before.unwrap_or_default(),
                                    addr,
                                );
                            }
                        }
                        // #1112 (round 23, Codex P2: an inbound mismatch
                        // stayed usable as a coordinator): the ledger note
                        // above keeps the frame guard armed across the
                        // close window; the pair verdict then refuses the
                        // inbound session BEFORE any cache write or
                        // admission — a rejected seed dialling back in
                        // gets the dial seams' refusal (bounded entry,
                        // closed connection, evicted cache row), so
                        // ant-quic's coordinator selection cannot reuse
                        // the live connection as transport assistance.
                        if let Some(addr) = addr {
                            if let SeedPinVerdict::Mismatch { .. } =
                                seed_pin_gate(addr, peer_conn.peer_id.0)
                            {
                                let _ = NetworkNode::refuse_seed_pin_mismatch_in(
                                    node_ref,
                                    addr,
                                    &peer_conn.peer_id,
                                    "accept",
                                    &seed_pin_rejections,
                                    #[cfg(test)]
                                    &test_seed_pin_rejection_ttl,
                                    bootstrap_cache.as_ref(),
                                )
                                .await;
                                continue;
                            }
                        }
                        if let (Some(ref cache), Some(addr)) = (&bootstrap_cache, addr) {
                            if reconnect_suppression_is_live(
                                reconnect_suppressions.as_ref(),
                                peer_conn.peer_id.0,
                            ) {
                                close_suppressed_inbound(
                                    node_ref,
                                    &peer_conn.peer_id,
                                    #[cfg(test)]
                                    &suppressed_inbound_probe,
                                )
                                .await;
                                continue;
                            }
                            if peer_conn.traversal_method.is_direct() {
                                merge_peer_addresses_in_cache(
                                    cache,
                                    peer_conn.peer_id,
                                    vec![addr],
                                    PeerSource::Connection,
                                )
                                .await;
                            }
                            if reconnect_suppression_is_live(
                                reconnect_suppressions.as_ref(),
                                peer_conn.peer_id.0,
                            ) {
                                close_suppressed_inbound(
                                    node_ref,
                                    &peer_conn.peer_id,
                                    #[cfg(test)]
                                    &suppressed_inbound_probe,
                                )
                                .await;
                                continue;
                            }
                        }
                        let addr =
                            addr.unwrap_or_else(|| std::net::SocketAddr::from(([0, 0, 0, 0], 0)));
                        let Some(evicted) = try_admit_inbound_peer(
                            reconnect_suppressions.as_ref(),
                            &event_sender,
                            connection_pool.as_ref(),
                            peer_conn.peer_id.0,
                            addr,
                        ) else {
                            close_suppressed_inbound(
                                node_ref,
                                &peer_conn.peer_id,
                                #[cfg(test)]
                                &suppressed_inbound_probe,
                            )
                            .await;
                            continue;
                        };
                        linked_peers.insert_live(peer_conn.peer_id, |p| {
                            node_ref.current_connection_generation(p).is_some()
                        });
                        note_peer_contact(&dead_peer_backoff, &peer_conn.peer_id.0);
                        feeler_probe_closes
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .remove(&peer_conn.peer_id.0);
                        if !evicted.is_empty() {
                            disconnect_pool_candidates(
                                node_ref,
                                &event_sender,
                                connection_pool.as_ref(),
                                reconnect_suppressions.as_ref(),
                                last_disconnect_reasons.as_ref(),
                                evicted,
                                "lru",
                            )
                            .await;
                        }
                    }
                    None => {
                        // #677: `None` is not only shutdown. ant-quic's
                        // `accept` also yields `None` — without
                        // `register_connected_peer` — when a re-keyed
                        // inbound registration lands on the Rejected path
                        // (a simultaneous-open tiebreaker loser,
                        // `p2p_endpoint::accept`) or errors. Breaking here
                        // left the daemon permanently deaf to inbound
                        // connections after a single rejected accept; the
                        // #510 rebuilt owner's dial then sat unadmitted in
                        // the accept queue for the whole barrier. A rejected
                        // accept consumed exactly one queued inbound, so
                        // continuing simply waits for the next one; exit
                        // only when the endpoint is really shutting down
                        // (the token ant-quic's shutdown drives — and x0x's
                        // own shutdown aborts this task anyway).
                        if !node_ref.is_running() {
                            debug!("Accept loop ended (node shutting down)");
                            break;
                        }
                        debug!("#677: inbound accept returned None without shutdown; continuing");
                        continue;
                    }
                }
            }

            debug!("NetworkNode accept loop stopped");
        })
    }

    fn spawn_connection_pool_eviction(&self) -> tokio::task::JoinHandle<()> {
        let node = Arc::clone(&self.node);
        let event_sender = self.event_sender.clone();
        let reconnect_suppressions = Arc::clone(&self.reconnect_suppressions);
        let last_disconnect_reasons = Arc::clone(&self.last_disconnect_reasons);
        let connection_pool = Arc::clone(&self.connection_pool);

        tokio::spawn(async move {
            let mut interval = tokio::time::interval(CONNECTION_POOL_EVICTION_INTERVAL);
            loop {
                interval.tick().await;

                let Some(node_ref) = node.read().await.as_ref().cloned() else {
                    debug!("Node not initialized, connection pool eviction stopping");
                    break;
                };

                run_connection_pool_eviction_sweep(
                    &node_ref,
                    &event_sender,
                    connection_pool.as_ref(),
                    reconnect_suppressions.as_ref(),
                    last_disconnect_reasons.as_ref(),
                    Instant::now(),
                )
                .await;
            }
        })
    }

    #[cfg(test)]
    async fn run_connection_pool_eviction_sweep_at(&self, now: Instant) {
        let Some(node_ref) = self.node.read().await.as_ref().cloned() else {
            return;
        };
        run_connection_pool_eviction_sweep(
            &node_ref,
            &self.event_sender,
            self.connection_pool.as_ref(),
            self.reconnect_suppressions.as_ref(),
            self.last_disconnect_reasons.as_ref(),
            now,
        )
        .await;
    }
}

// ============================================================================
// PeerId Conversion Helpers
// ============================================================================

/// Short hex prefix for compact logging of 32-byte peer/machine IDs.
pub(crate) fn hex_prefix(bytes: &[u8; 32], n: usize) -> String {
    let n = n.min(32);
    let mut s = String::with_capacity(n * 2);
    for b in &bytes[..n] {
        use std::fmt::Write;
        let _ = write!(&mut s, "{:02x}", b);
    }
    s
}

/// Build a plane-hello frame (issue #206): `[0x20][len: u8][plane_id]`.
/// `plane_id` is validated at node construction, so the length always fits
/// the `u8` prefix.
fn build_plane_hello_frame(plane_id: &str) -> Vec<u8> {
    let mut frame = Vec::with_capacity(2 + plane_id.len());
    frame.push(PLANE_HELLO_STREAM_TYPE);
    frame.push(plane_id.len() as u8);
    frame.extend_from_slice(plane_id.as_bytes());
    frame
}

/// Event union for the plane gatekeeper's two connection signals (issue
/// #206): x0x network events and ant-quic peer-lifecycle events.
enum GatekeeperEvent {
    /// x0x-level network event (dials, accepts, disconnects).
    Network(NetworkEvent),
    /// ant-quic peer-lifecycle event — covers connections ant-quic creates
    /// internally (mDNS auto-connect) that never surface as
    /// [`NetworkEvent::PeerConnected`].
    Lifecycle(ant_quic::PeerId, ant_quic::PeerLifecycleEvent),
}

/// Gatekeeper connect handler (issue #206): register the peer as
/// plane-pending and send our plane hello. With `reset = false` an existing
/// entry is kept (the peer's hello may have raced ahead and already cleared
/// it); with `reset = true` (lifecycle `Replaced`) the peer is re-gated
/// until its hello on the new connection generation re-verifies the plane.
/// Record a successful plane verification for `peer` (issue #206), pruning
/// expired entries opportunistically so the map stays bounded.
fn record_plane_cleared(cleared_at: &Arc<Mutex<HashMap<AntPeerId, Instant>>>, peer: AntPeerId) {
    let mut map = match cleared_at.lock() {
        Ok(m) => m,
        Err(poisoned) => poisoned.into_inner(),
    };
    let now = Instant::now();
    if map.len() >= 1024 {
        map.retain(|_, at| now.duration_since(*at) < PLANE_REVERIFY_TTL);
    }
    map.insert(peer, now);
}

/// True if `peer`'s plane was verified within [`PLANE_REVERIFY_TTL`].
fn plane_recently_cleared(
    cleared_at: &Arc<Mutex<HashMap<AntPeerId, Instant>>>,
    peer: &AntPeerId,
) -> bool {
    let map = match cleared_at.lock() {
        Ok(m) => m,
        Err(poisoned) => poisoned.into_inner(),
    };
    map.get(peer)
        .is_some_and(|at| at.elapsed() < PLANE_REVERIFY_TTL)
}

/// Rate-limit reply plane hellos sent to peers already in `Cleared` state so
/// restarted peers heal cleanly without amplification (issue #2528).
fn should_send_plane_hello_reply(
    replied_at: &Arc<Mutex<HashMap<AntPeerId, Instant>>>,
    peer: AntPeerId,
) -> bool {
    let mut map = match replied_at.lock() {
        Ok(m) => m,
        Err(poisoned) => poisoned.into_inner(),
    };
    let now = Instant::now();
    if let Some(last) = map.get(&peer) {
        if now.duration_since(*last) < PLANE_HELLO_RETRY_INTERVAL {
            return false;
        }
    }
    if map.len() >= 1024 {
        map.retain(|_, at| now.duration_since(*at) < PLANE_HELLO_RETRY_INTERVAL);
    }
    map.insert(peer, now);
    true
}

// One selection body for the existing method and its test-only observation path.
// Recorder work is absent from non-test compilation; neither path adds a probe.
pub(crate) async fn select_gossip_peers<Q, F, A>(
    query: Q,
    mut admission: F,
    #[cfg(test)] recorder: Option<&gossip_selection_diagnostics::Recorder>,
) -> Vec<AntPeerId>
where
    Q: std::future::Future<Output = Vec<AntPeerId>>,
    F: FnMut(AntPeerId) -> A,
    A: std::future::Future<Output = PeerAdmission>,
{
    let mut admitted = Vec::new();
    #[cfg(test)]
    if let Some(recorder) = recorder {
        recorder.query_started();
    }
    let candidates = query.await;
    #[cfg(test)]
    if let Some(recorder) = recorder {
        recorder.query_returned(&candidates);
    }
    for peer in candidates {
        #[cfg(test)]
        if let Some(recorder) = recorder {
            recorder.admission_started();
        }
        let verdict = admission(peer).await;
        #[cfg(test)]
        if let Some(recorder) = recorder {
            recorder.admission_returned(verdict);
        }
        if verdict == PeerAdmission::Admitted {
            admitted.push(peer);
        }
    }
    #[cfg(test)]
    if let Some(recorder) = recorder {
        recorder.completed();
    }
    admitted
}

/// Per-acquisition test evidence, never a source of admission decisions.
#[cfg(test)]
pub(crate) mod gossip_selection_diagnostics {
    use super::{AntPeerId, PeerAdmission};
    use serde::Serialize;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use tokio::time::Instant;

    const MAX_ROWS: usize = 16;
    const LABELS: [&str; 4] = ["G5", "D5", "O5", "W5"];

    #[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
    pub(crate) enum Stage {
        NotStarted,
        CandidateQueryInFlight,
        AdmissionsInProgress,
        Complete,
    }

    #[derive(Debug, Clone, Serialize)]
    struct Candidate {
        ordinal: usize,
        peer_id_hex: String,
        alias: Option<&'static str>,
        admission_begin_ns: Option<u64>,
        admission_end_ns: Option<u64>,
        verdict: Option<&'static str>,
    }

    #[derive(Debug, Clone, Serialize)]
    pub(crate) struct Snapshot {
        stage: Stage,
        query_begin_ns: Option<u64>,
        query_end_ns: Option<u64>,
        completed_ns: Option<u64>,
        total_candidates: Option<u64>,
        duplicate_candidates: Option<u64>,
        unknown_candidates: Option<u64>,
        candidate_overflow: bool,
        counter_overflow: bool,
        clock_incomplete: bool,
        poisoned: bool,
        identity_map_valid: bool,
        candidates: Vec<Candidate>,
        #[serde(skip)]
        next_admission: usize,
    }

    impl Snapshot {
        pub(crate) fn complete(&self) -> bool {
            self.stage == Stage::Complete && self.decision_fields_complete()
        }

        fn decision_fields_complete(&self) -> bool {
            self.identity_map_valid
                && !self.poisoned
                && !self.candidate_overflow
                && !self.counter_overflow
                && !self.clock_incomplete
                && self.duplicate_candidates == Some(0)
                && self.unknown_candidates == Some(0)
        }

        pub(crate) fn edge(&self, expected: [u8; 32]) -> &'static str {
            if !self.decision_fields_complete() || self.query_end_ns.is_none() {
                return "Unknown";
            }
            let full = hex::encode(expected);
            match self.candidates.iter().find(|row| row.peer_id_hex == full) {
                None if self.stage == Stage::Complete => "AbsentFromReturnedCandidates",
                None => "Unknown",
                Some(row) => match row.verdict {
                    Some("Suppressed") => "CandidateAdmissionSuppressed",
                    Some("NotConnected") => "CandidateAdmissionNotConnected",
                    Some("PlanePending") => "CandidateAdmissionPlanePending",
                    Some("Admitted") => "CandidateAdmissionAdmitted",
                    _ => "CandidateAdmissionUnfinished",
                },
            }
        }
    }

    #[derive(Debug, Clone)]
    pub(crate) struct Recorder {
        start: Instant,
        identities: Option<[[u8; 32]; 4]>,
        state: Arc<Mutex<Snapshot>>,
        poisoned: Arc<AtomicBool>,
    }

    impl Recorder {
        pub(crate) fn new(start: Instant, identities: Option<[[u8; 32]; 4]>) -> Self {
            let identities = identities
                .filter(|ids| ids.iter().enumerate().all(|(i, id)| !ids[..i].contains(id)));
            Self {
                start,
                identities,
                state: Arc::new(Mutex::new(Snapshot {
                    stage: Stage::NotStarted,
                    query_begin_ns: None,
                    query_end_ns: None,
                    completed_ns: None,
                    total_candidates: None,
                    duplicate_candidates: None,
                    unknown_candidates: None,
                    candidate_overflow: false,
                    counter_overflow: false,
                    clock_incomplete: false,
                    poisoned: false,
                    identity_map_valid: identities.is_some(),
                    candidates: Vec::new(),
                    next_admission: 0,
                })),
                poisoned: Arc::new(AtomicBool::new(false)),
            }
        }

        fn write(&self, update: impl FnOnce(&mut Snapshot, Option<u64>)) {
            let at = Instant::now()
                .checked_duration_since(self.start)
                .and_then(|duration| u64::try_from(duration.as_nanos()).ok());
            match self.state.lock() {
                Ok(mut state) => {
                    state.clock_incomplete |= at.is_none();
                    update(&mut state, at);
                }
                Err(_) => self.poisoned.store(true, Ordering::Relaxed),
            }
        }

        pub(super) fn query_started(&self) {
            self.write(|s, at| {
                s.stage = Stage::CandidateQueryInFlight;
                s.query_begin_ns = at;
            });
        }

        pub(super) fn query_returned(&self, peers: &[AntPeerId]) {
            self.write(|s, at| {
                s.stage = Stage::AdmissionsInProgress;
                s.query_end_ns = at;
                s.total_candidates = u64::try_from(peers.len()).ok();
                s.counter_overflow |= s.total_candidates.is_none();
                s.candidate_overflow = peers.len() > MAX_ROWS;
                // Full duplicate accounting is bounded by the retained-row cap.
                // Beyond it, null and overflow forbid any absence inference.
                s.duplicate_candidates = (!s.candidate_overflow).then(|| {
                    peers
                        .iter()
                        .enumerate()
                        .filter(|(i, peer)| peers[..*i].contains(peer))
                        .count() as u64
                });
                s.unknown_candidates = self
                    .identities
                    .map(|ids| peers.iter().filter(|peer| !ids.contains(&peer.0)).count())
                    .and_then(|n| u64::try_from(n).ok());
                s.candidates = peers
                    .iter()
                    .take(MAX_ROWS)
                    .enumerate()
                    .map(|(ordinal, peer)| Candidate {
                        ordinal,
                        peer_id_hex: hex::encode(peer.0),
                        alias: self
                            .identities
                            .and_then(|ids| ids.iter().position(|id| *id == peer.0))
                            .map(|i| LABELS[i]),
                        admission_begin_ns: None,
                        admission_end_ns: None,
                        verdict: None,
                    })
                    .collect();
            });
        }

        pub(super) fn admission_started(&self) {
            self.write(|s, at| {
                if let Some(row) = s.candidates.get_mut(s.next_admission) {
                    row.admission_begin_ns = at;
                }
            });
        }

        pub(super) fn admission_returned(&self, verdict: PeerAdmission) {
            self.write(|s, at| {
                if let Some(row) = s.candidates.get_mut(s.next_admission) {
                    row.admission_end_ns = at;
                    row.verdict = Some(match verdict {
                        PeerAdmission::Suppressed => "Suppressed",
                        PeerAdmission::NotConnected => "NotConnected",
                        PeerAdmission::PlanePending => "PlanePending",
                        PeerAdmission::Admitted => "Admitted",
                    });
                }
                match s.next_admission.checked_add(1) {
                    Some(next) => s.next_admission = next,
                    None => s.counter_overflow = true,
                }
            });
        }

        pub(super) fn completed(&self) {
            self.write(|s, at| {
                s.stage = Stage::Complete;
                s.completed_ns = at;
            });
        }

        pub(crate) fn snapshot(&self) -> Snapshot {
            let mut snapshot = match self.state.lock() {
                Ok(state) => state.clone(),
                Err(poisoned) => {
                    self.poisoned.store(true, Ordering::Relaxed);
                    poisoned.into_inner().clone()
                }
            };
            snapshot.poisoned = self.poisoned.load(Ordering::Relaxed);
            snapshot
        }
    }

    #[tokio::test(start_paused = true)]
    async fn selection_diagnostic_preserves_actual_core_calls_and_output() {
        let ids = [[1; 32], [2; 32], [3; 32], [4; 32]];
        let peers = ids.map(ant_quic::PeerId).to_vec();
        let expected = vec![ant_quic::PeerId(ids[3])];
        for recorded in [false, true] {
            let recorder = Recorder::new(Instant::now(), Some(ids));
            let calls = std::cell::RefCell::new(Vec::new());
            let query = std::cell::Cell::new(0);
            let output = super::select_gossip_peers(
                async {
                    query.set(query.get() + 1);
                    peers.clone()
                },
                |peer| {
                    calls.borrow_mut().push(peer);
                    std::future::ready(match peer.0[0] {
                        1 => PeerAdmission::Suppressed,
                        2 => PeerAdmission::NotConnected,
                        3 => PeerAdmission::PlanePending,
                        _ => PeerAdmission::Admitted,
                    })
                },
                recorded.then_some(&recorder),
            )
            .await;
            assert_eq!(query.get(), 1);
            assert_eq!(*calls.borrow(), peers);
            assert_eq!(output, expected);
            if recorded {
                let snapshot = recorder.snapshot();
                assert!(snapshot.complete());
                assert_eq!(
                    ids.map(|id| snapshot.edge(id)),
                    [
                        "CandidateAdmissionSuppressed",
                        "CandidateAdmissionNotConnected",
                        "CandidateAdmissionPlanePending",
                        "CandidateAdmissionAdmitted",
                    ]
                );
            }
        }
        let recorder = Recorder::new(Instant::now(), Some(ids));
        let output = super::select_gossip_peers(
            std::future::ready(Vec::new()),
            |_| async { panic!("empty returned candidates must not call admission") },
            Some(&recorder),
        )
        .await;
        assert!(output.is_empty());
        assert_eq!(
            recorder.snapshot().edge(ids[0]),
            "AbsentFromReturnedCandidates"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn selection_diagnostic_keeps_partial_query_and_admission_on_drop() {
        let ids = [[1; 32], [2; 32], [3; 32], [4; 32]];
        let recorder = Recorder::new(Instant::now(), Some(ids));
        let future = super::select_gossip_peers(
            std::future::pending(),
            |_| std::future::ready(PeerAdmission::Admitted),
            Some(&recorder),
        );
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(1), future)
                .await
                .is_err()
        );
        let query = recorder.snapshot();
        assert_eq!(query.stage, Stage::CandidateQueryInFlight);
        assert_eq!(query.total_candidates, None);
        assert_eq!(query.edge(ids[0]), "Unknown");
        let recorder = Recorder::new(Instant::now(), Some(ids));
        let calls = std::cell::Cell::new(0);
        let future = super::select_gossip_peers(
            std::future::ready(vec![ant_quic::PeerId(ids[0]), ant_quic::PeerId(ids[1])]),
            |peer| {
                calls.set(calls.get() + 1);
                async move {
                    if peer.0 == ids[1] {
                        std::future::pending::<()>().await;
                    }
                    PeerAdmission::Admitted
                }
            },
            Some(&recorder),
        );
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(1), future)
                .await
                .is_err()
        );
        let partial = recorder.snapshot();
        assert_eq!(calls.get(), 2);
        assert_eq!(partial.stage, Stage::AdmissionsInProgress);
        assert_eq!(partial.edge(ids[0]), "CandidateAdmissionAdmitted");
        assert_eq!(partial.edge(ids[1]), "CandidateAdmissionUnfinished");
        assert!(partial.candidates[1].admission_begin_ns.is_some());
        assert!(partial.candidates[1].admission_end_ns.is_none());
        let frozen = serde_json::to_value(&partial).unwrap();
        tokio::time::advance(std::time::Duration::from_secs(1)).await;
        assert_eq!(serde_json::to_value(recorder.snapshot()).unwrap(), frozen);
        assert_eq!(calls.get(), 2, "drop leaves no producer task");
    }

    #[tokio::test(start_paused = true)]
    async fn selection_diagnostic_bounds_unknown_duplicate_and_bad_map() {
        let ids = [[1; 32], [2; 32], [3; 32], [4; 32]];
        for (peers, map) in [
            (vec![ant_quic::PeerId(ids[0]); MAX_ROWS + 1], Some(ids)),
            (vec![ant_quic::PeerId(ids[0]); 2], Some(ids)),
            (vec![ant_quic::PeerId([9; 32])], Some(ids)),
            (vec![ant_quic::PeerId(ids[0])], Some([[1; 32]; 4])),
        ] {
            let recorder = Recorder::new(Instant::now(), map);
            let calls = std::cell::Cell::new(0);
            let output = super::select_gossip_peers(
                std::future::ready(peers.clone()),
                |_| {
                    calls.set(calls.get() + 1);
                    std::future::ready(PeerAdmission::Admitted)
                },
                Some(&recorder),
            )
            .await;
            assert_eq!(
                output, peers,
                "diagnostic refusal cannot truncate actual selection"
            );
            assert_eq!(calls.get(), peers.len());
            let snapshot = recorder.snapshot();
            assert!(snapshot.candidates.len() <= MAX_ROWS);
            assert!(!snapshot.complete());
            assert_eq!(snapshot.edge(ids[3]), "Unknown");
            if peers.len() > MAX_ROWS {
                assert!(snapshot.candidate_overflow);
                assert_eq!(snapshot.duplicate_candidates, None);
                assert_eq!(snapshot.total_candidates, Some(peers.len() as u64));
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn selection_diagnostic_poison_clock_and_counter_do_not_change_selection() {
        let ids = [[1; 32], [2; 32], [3; 32], [4; 32]];
        for mutation in 0..3 {
            let start = Instant::now()
                + if mutation == 1 {
                    std::time::Duration::from_secs(1)
                } else {
                    std::time::Duration::ZERO
                };
            let recorder = Recorder::new(start, Some(ids));
            if mutation == 0 {
                let state = Arc::clone(&recorder.state);
                assert!(std::panic::catch_unwind(|| {
                    let _guard = state.lock().unwrap();
                    panic!("inert poison control");
                })
                .is_err());
            } else if mutation == 2 {
                recorder.state.lock().unwrap().next_admission = usize::MAX;
            }
            let output = super::select_gossip_peers(
                std::future::ready(vec![ant_quic::PeerId(ids[0])]),
                |_| std::future::ready(PeerAdmission::Admitted),
                Some(&recorder),
            )
            .await;
            assert_eq!(output, vec![ant_quic::PeerId(ids[0])]);
            let snapshot = recorder.snapshot();
            assert!(!snapshot.complete());
            assert_eq!(snapshot.edge(ids[0]), "Unknown");
            match mutation {
                0 => assert!(snapshot.poisoned),
                1 => assert!(snapshot.clock_incomplete),
                _ => assert!(snapshot.counter_overflow),
            }
        }
    }
}

/// Project ant-quic's transport-filtered connection snapshot to peer IDs.
///
/// Filtering belongs upstream because ant-quic owns every transport-specific
/// routability rule. In particular, constrained BLE/LoRa peers need no QUIC
/// lifecycle winner but remain valid send and gossip carriers.
fn send_ready_peer_ids(
    peers: impl IntoIterator<Item = ant_quic::PeerConnection>,
) -> Vec<AntPeerId> {
    peers
        .into_iter()
        .map(|connection| connection.peer_id)
        .collect()
}

#[allow(clippy::too_many_arguments)]
async fn plane_note_connected(
    plane_id: &str,
    plane_peers: &Arc<Mutex<HashMap<AntPeerId, PlanePeerState>>>,
    plane_cleared_at: &Arc<Mutex<HashMap<AntPeerId, Instant>>>,
    node: &Arc<RwLock<Option<LinkNode>>>,
    bandwidth: &Arc<BandwidthCounters>,
    upload_cap: &Arc<UploadCap>,
    peer_id: [u8; 32],
    reset: bool,
) {
    let peer = ant_quic::PeerId(peer_id);
    // Issue #1403: a clock belongs to the live connection generation. x0x
    // emits `PeerConnected` after the dial returns, so the gatekeeper can
    // apply it after the `Closed` of that connection. Such a late event
    // finds no live generation and starts no clock.
    let current = node
        .read()
        .await
        .as_ref()
        .and_then(|link| link.current_connection_generation(&peer))
        .filter(|generation| *generation != STALE_GENERATION_SENTINEL);
    if let Some(generation) = current {
        // A peer whose plane was verified within PLANE_REVERIFY_TTL keeps its
        // clearance across connection generations: churn (supersedes,
        // proactive reconnects) must not re-gate it and black-hole its gossip
        // frames. The hello is still (re)sent below, so a genuine plane
        // change is refused by the mismatch path, which also purges the
        // clearance.
        let seed = if plane_recently_cleared(plane_cleared_at, &peer) {
            PlanePeerState::Cleared
        } else {
            PlanePeerState::Pending {
                since: Instant::now(),
                generation,
            }
        };
        let mut map = match plane_peers.lock() {
            Ok(m) => m,
            Err(poisoned) => poisoned.into_inner(),
        };
        // Without `reset`, keep a hello match and keep the entry of this
        // generation (its clock is already running). An entry for another
        // generation is replaced: its time does not count here.
        let keep = !reset
            && match map.get(&peer) {
                Some(PlanePeerState::Cleared) => true,
                Some(
                    PlanePeerState::Pending {
                        generation: entry, ..
                    }
                    | PlanePeerState::LegacyCleared { generation: entry },
                ) => *entry == generation,
                None => false,
            };
        if !keep {
            map.insert(peer, seed);
        }
    } else if reset {
        // The replacing generation is already gone: drop the old clock.
        let mut map = match plane_peers.lock() {
            Ok(m) => m,
            Err(poisoned) => poisoned.into_inner(),
        };
        map.remove(&peer);
    }
    let frame = build_plane_hello_frame(plane_id);
    let node = Arc::clone(node);
    let bandwidth = Arc::clone(bandwidth);
    let upload_cap = Arc::clone(upload_cap);
    tokio::spawn(async move {
        let node = node.read().await.as_ref().cloned();
        if let Some(node) = node {
            match node.send(&peer, &frame).await {
                Ok(()) => {
                    let bytes = frame.len() as u64;
                    bandwidth.record_sent(BandwidthKind::Other, bytes);
                    upload_cap.record_sent(UploadClass::NeverWait, bytes);
                }
                Err(e) => tracing::debug!(
                    target: "x0x::connect",
                    peer_id_prefix = %hex_prefix(&peer.0, 4),
                    error = %e,
                    "plane hello send failed"
                ),
            }
        }
    });
}

fn allowlist_permits_peer(
    allowlist: &std::collections::HashSet<[u8; 32]>,
    peer_id: &[u8; 32],
) -> bool {
    allowlist.is_empty() || allowlist.contains(peer_id)
}

/// One plane-gate decision for `peer` (issue #206), with the #1403 rule:
/// legacy-grace admission happens only after one connection generation
/// stays the transport winner, with no hello, for [`PLANE_LEGACY_GRACE`].
///
/// `current` is the peer's live, non-sentinel connection generation, or
/// `None` when the peer has no live connection or the read failed.
/// `recently_cleared` reports a hello match within [`PLANE_REVERIFY_TTL`];
/// it is called only when the decision needs it. Returns whether gossip
/// with `peer` is plane-allowed, and writes the next state into `map`.
///
/// - A hello match ([`PlanePeerState::Cleared`]) is allowed.
/// - With no live generation, no clock starts or runs and nothing is
///   inserted. Only a recent hello match is allowed.
/// - An entry for another generation restarts the clock on `current` (or
///   becomes `Cleared` after a recent hello match).
/// - A `Pending` entry for `current` is promoted to
///   [`PlanePeerState::LegacyCleared`] when the whole grace has passed.
fn plane_gate_step(
    map: &mut HashMap<AntPeerId, PlanePeerState>,
    peer: AntPeerId,
    current: Option<u64>,
    recently_cleared: impl FnOnce() -> bool,
    require_plane_hello: bool,
    now: Instant,
) -> bool {
    let entry = map.get(&peer).copied();
    if entry == Some(PlanePeerState::Cleared) {
        return true;
    }
    let Some(generation) = current else {
        return recently_cleared();
    };
    match entry {
        Some(PlanePeerState::LegacyCleared {
            generation: cleared,
        }) if cleared == generation => !require_plane_hello,
        Some(PlanePeerState::Pending {
            since,
            generation: pending,
        }) if pending == generation => {
            if !require_plane_hello && now.duration_since(since) >= PLANE_LEGACY_GRACE {
                map.insert(peer, PlanePeerState::LegacyCleared { generation });
                true
            } else {
                false
            }
        }
        // No entry, or an entry for another generation: `current` starts
        // its own clock. A peer whose hello matched within the TTL stays
        // cleared across the generation (issue #206 churn fix).
        _ => {
            if recently_cleared() {
                map.insert(peer, PlanePeerState::Cleared);
                true
            } else {
                map.insert(
                    peer,
                    PlanePeerState::Pending {
                        since: now,
                        generation,
                    },
                );
                false
            }
        }
    }
}

/// Drop the plane bookkeeping of a closed connection (issue #206).
///
/// Issue #1403: a lifecycle `Closed { generation }` (`closed = Some(..)`)
/// removes a `Pending` or `LegacyCleared` entry only when the entry names
/// that generation. So a late `Closed` for an older connection keeps the
/// clock of the live one. A network `PeerDisconnected` has no generation
/// (`closed = None`) and removes the entry. Any close removes a hello match
/// (`Cleared`); the next connection seeds it again from
/// [`PLANE_REVERIFY_TTL`]. Removal is the safe direction: the next gate
/// read starts a new clock.
fn plane_note_closed(
    plane_peers: &Mutex<HashMap<AntPeerId, PlanePeerState>>,
    peer: AntPeerId,
    closed: Option<u64>,
) {
    let mut map = match plane_peers.lock() {
        Ok(m) => m,
        Err(poisoned) => poisoned.into_inner(),
    };
    plane_note_closed_in(&mut map, peer, closed);
}

/// [`plane_note_closed`] on a map that the caller has locked.
fn plane_note_closed_in(
    map: &mut HashMap<AntPeerId, PlanePeerState>,
    peer: AntPeerId,
    closed: Option<u64>,
) {
    let other_generation = match (map.get(&peer), closed) {
        (
            Some(
                PlanePeerState::Pending { generation, .. }
                | PlanePeerState::LegacyCleared { generation },
            ),
            Some(closed),
        ) => *generation != closed,
        _ => false,
    };
    if !other_generation {
        map.remove(&peer);
    }
}

/// Apply every lifecycle event queued for the plane gate (#1403 R2). The
/// caller holds the `plane_peers` lock and passes its map.
///
/// The gatekeeper task applies the same events, but asynchronously, so a
/// gate read can come first. ant-quic can also restore a superseded
/// connection with its old generation number (`WinnerUnavailableFallback`),
/// so a generation match alone does not prove that the connection stayed
/// the winner for the whole grace. ant-quic sends `Replaced` (with
/// `Closing` and `Closed` for the old generation) when a new winner's outer
/// registration runs. When that event is queued before the restore, the
/// drain sees the supersede.
///
/// - `Replaced` is a winner change. It drops the peer's
///   generation-bound entry (`Pending` or `LegacyCleared`), and the next
///   decision starts a new clock. A hello match (`Cleared`) stays: it is
///   per peer, and the gatekeeper re-gates it on `Replaced` as before.
/// - `Closed { generation }` applies [`plane_note_closed_in`].
/// - A lagged receiver lost events, so every generation-bound entry is
///   dropped.
///
/// The drain only removes entries. It can delay a legacy admission, but it
/// can never admit a peer.
///
/// Residual (partial fix, David D281; finish in 0.49 with ant-quic#330):
/// the drain fences a winner change only after ant-quic has queued its
/// `Replaced`. In ant-quic 0.27.61, B can supersede A (A stays open as a
/// fallback), then B can close and ant-quic can restore A with the same
/// generation, all before B's outer registration publishes `Replaced`.
/// That registration waits for reader setup and for the connected-peer and
/// stats write locks, and nothing bounds that wait. A gate read in this
/// window has no event to drain, so it admits A from A's earlier Live
/// period (an expired `Pending` clock or `LegacyCleared { A }`). If the
/// delayed registration then reads A as the live snapshot again, and A is
/// the last published generation, ant-quic sends no `Replaced` at all, so
/// the A→B→A history is lost. A full fix binds the grace to ant-quic's
/// Live-period epoch, which ant-quic#330 asks it to expose. The ignored
/// tests `issue1403_unpublished_restore_*` model this case.
fn drain_plane_lifecycle(
    receiver: &Mutex<Option<PlaneLifecycleReceiver>>,
    map: &mut HashMap<AntPeerId, PlanePeerState>,
) {
    let mut guard = match receiver.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    let Some(events) = guard.as_mut() else {
        return;
    };
    let mut stream_closed = false;
    loop {
        match events.try_recv() {
            Ok((peer, ant_quic::PeerLifecycleEvent::Replaced { .. })) => {
                if matches!(
                    map.get(&peer),
                    Some(PlanePeerState::Pending { .. } | PlanePeerState::LegacyCleared { .. })
                ) {
                    map.remove(&peer);
                }
            }
            Ok((peer, ant_quic::PeerLifecycleEvent::Closed { generation, .. })) => {
                plane_note_closed_in(map, peer, Some(generation));
            }
            Ok(_) => {}
            Err(broadcast::error::TryRecvError::Lagged(_)) => {
                map.retain(|_, state| *state == PlanePeerState::Cleared);
            }
            Err(broadcast::error::TryRecvError::Empty) => break,
            Err(broadcast::error::TryRecvError::Closed) => {
                stream_closed = true;
                break;
            }
        }
    }
    if stream_closed {
        // The node is gone (shutdown). Nothing more can arrive.
        *guard = None;
    }
}

/// #1112 (round 11): per-peer ledger of (connection generation, observed
/// address) pairs — the source-session evidence the frame guard reads.
/// Round 12: entries carry a timestamp and expire, and the ledger has a
/// global peer bound, so churn cannot grow it without limit.
type SessionAddrLedger = std::collections::HashMap<AntPeerId, Vec<(u64, SocketAddr, Instant)>>;

/// How long a session-address entry stays readable (#1112 round 12):
/// generous against queue drainage, bounded against growth.
const SESSION_ADDR_LEDGER_TTL: Duration = Duration::from_secs(3600);

/// Upper bound on ledgered identities (#1112 round 12). Reached only
/// after an hour of heavy churn; the oldest-touched peers leave first.
const SESSION_ADDR_LEDGER_MAX_PEERS: usize = 512;

/// Write into the session-address ledger (#1112, rounds 11-14): the
/// address a connection generation of a peer lives on. SCOPED TO PINNED
/// ADDRESSES (round 14): evidence for an unpinned address can never
/// refuse a frame — the pair verdict is TOFU there — so only
/// seed-address sessions enter the ledger. That keeps it tiny and keeps
/// the pump's per-frame write work off every ordinary peer. Entries keep
/// the most recent few generations per peer (a RECONNECT at the same
/// address never deletes an earlier generation's evidence — queued
/// frames of the old generation still need it), expire on
/// [`SESSION_ADDR_LEDGER_TTL`], and the identity count is bounded by
/// [`SESSION_ADDR_LEDGER_MAX_PEERS`]. A no-op while the pin table is
/// empty. The ledger records matching and mismatching identities alike:
/// it is the KNOWN-provenance source the frame guard's pair verdict
/// reads, never a refusal trigger on its own (Engineer ruling, 23 Oct
/// 2026).
fn note_session_address_in(
    ledger: &Arc<Mutex<SessionAddrLedger>>,
    peer: AntPeerId,
    generation: u64,
    addr: SocketAddr,
) {
    if dial_pin_table().is_empty() {
        return;
    }
    let addr = normalize_v4_mapped_addr(addr);
    // Only pinned addresses: evidence elsewhere cannot refuse anything.
    if pinned_seed_peer_ids(addr).is_empty() {
        return;
    }
    let now = Instant::now();
    let mut ledger = ledger
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let entries = ledger.entry(peer).or_default();
    entries.retain(|(gen, _, at)| {
        *gen != generation && now.duration_since(*at) < SESSION_ADDR_LEDGER_TTL
    });
    entries.push((generation, addr, now));
    const PER_PEER_GENERATIONS: usize = 8;
    let excess = entries.len().saturating_sub(PER_PEER_GENERATIONS);
    entries.drain(..excess);
    if ledger.len() > SESSION_ADDR_LEDGER_MAX_PEERS {
        // Evict the peer whose newest entry is the oldest.
        if let Some(oldest) = ledger
            .iter()
            .filter(|(_, v)| !v.is_empty())
            .min_by_key(|(_, v)| {
                v.iter()
                    .map(|(_, _, at)| *at)
                    .max()
                    .unwrap_or_else(Instant::now)
            })
            .map(|(k, _)| *k)
        {
            ledger.remove(&oldest);
        }
    }
}

/// End the peer's dead-peer backoff. The save runs detached so that accept
/// and event loops do not wait for the disk.
fn note_peer_contact(backoff: &Arc<DeadPeerBackoff>, peer_id: &[u8; 32]) {
    if backoff.record_contact(peer_id) {
        let backoff = Arc::clone(backoff);
        tokio::spawn(async move { backoff.save().await });
    }
}

/// Convert ant-quic PeerId to saorsa-gossip PeerId
fn ant_to_gossip_peer_id(ant_id: &AntPeerId) -> GossipPeerId {
    GossipPeerId::new(ant_id.0)
}

/// Convert saorsa-gossip PeerId to ant-quic PeerId
fn gossip_to_ant_peer_id(gossip_id: &GossipPeerId) -> AntPeerId {
    ant_quic::PeerId(gossip_id.to_bytes())
}

// ============================================================================
// GossipTransport Implementation
// ============================================================================

#[async_trait::async_trait]
impl saorsa_gossip_transport::GossipTransport for NetworkNode {
    async fn dial(&self, peer: GossipPeerId, addr: SocketAddr) -> anyhow::Result<()> {
        let ant_peer = gossip_to_ant_peer_id(&peer);

        // Issue #292 invariant C: the dial gate outranks the connected
        // fast-path — a suppressed peer must not read as a successful
        // gossip dial even while a transient transport connection exists.
        self.dial_gated(&ant_peer, "eager_set")
            .await
            .map_err(|e| anyhow::anyhow!("dial refused: {}", e))?;

        // Check if already connected
        let caller = DialCaller::here("eager_set");
        let node = self.require_node().await?;
        match self.existing_connection_state(&node, &ant_peer).await {
            Some(ExistingConnection::Udp(addr, _)) => {
                self.enforce_seed_pin_on_answered_id_dial(&node, addr, &ant_peer, caller.origin)
                    .await
                    .map_err(|e| anyhow::anyhow!("dial refused: {}", e))?;
                self.note_skipped_dial(&node, &ant_peer, caller);
                return Ok(());
            }
            Some(ExistingConnection::NonUdp) => {
                self.note_skipped_dial(&node, &ant_peer, caller);
                return Ok(());
            }
            None => {}
        }
        self.refuse_if_held(&ant_peer, caller).await?;

        // #398: peer-authenticated dial. Dialling by bare address skipped
        // ant-quic's HolePunching/Relay stages (they require the target's
        // PeerId), so an eager-set peer behind a NAT could never be
        // re-reached. `connect_peer_with_addrs` runs the full
        // direct→punch→relay ladder and errors on identity mismatch.
        let (_, connected_peer) = self
            .connect_peer_with_addrs(ant_peer, vec![addr])
            .await
            .map_err(|e| anyhow::anyhow!("dial failed: {}", e))?;

        // Defence in depth: connect_peer_with_addrs already refuses a
        // mismatched identity; keep the check as an invariant guard.
        if connected_peer != ant_peer {
            warn!(
                "SECURITY: Peer mismatch - expected {:?}, got {:?}",
                peer, connected_peer
            );
            // The wrong identity is now connected (and cached by connect_addr).
            // Tear it down with a PolicyRejection tombstone so neither the
            // proactive reconnect scheduler nor the lifecycle Closed watcher
            // redials it (review: wrong pinned peers stay disconnected).
            let _ = self
                .disconnect_with_reason(&connected_peer, DisconnectReason::PolicyRejection)
                .await;
            return Err(anyhow::anyhow!(
                "Connected to unexpected peer {:?} when dialing {:?}",
                connected_peer,
                peer
            ));
        }

        Ok(())
    }

    async fn dial_bootstrap(&self, addr: SocketAddr) -> anyhow::Result<GossipPeerId> {
        // Address-only: no id pre-socket, so the #292 suppression gate is
        // connect_addr's post-handshake re-check of the answered id.
        // Passes origin `"bootstrap"` so the shared address-dial boundary
        // enforces `pinned_bootstrap_peers` on this path as well (issue #2528).
        let ant_peer_id = self
            .connect_addr_with_origin(addr, DialCaller::here("bootstrap"))
            .await
            .map_err(|e| anyhow::anyhow!("bootstrap dial failed: {}", e))?;

        Ok(ant_to_gossip_peer_id(&ant_peer_id))
    }

    async fn listen(&self, _bind: SocketAddr) -> anyhow::Result<()> {
        // No-op: NetworkNode binds its QUIC transport during construction
        debug!("listen() no-op - NetworkNode already bound");
        Ok(())
    }

    async fn close(&self) -> anyhow::Result<()> {
        self.try_shutdown().await.map_err(anyhow::Error::new)
    }

    async fn send_to_peer(
        &self,
        peer: GossipPeerId,
        stream_type: saorsa_gossip_transport::GossipStreamType,
        data: bytes::Bytes,
    ) -> anyhow::Result<()> {
        #[cfg(test)]
        if stream_type == saorsa_gossip_transport::GossipStreamType::PubSub {
            if let Ok(mut guard) = self.pubsub_send_capture.lock() {
                guard.push(data.clone());
            }
        }
        let ant_peer = gossip_to_ant_peer_id(&peer);

        // Issue #292 invariant B + #1112: no gossip stream is opened toward
        // a reconnect-suppressed peer or a seed-pin-rejected session.
        // Reported as success for the same reason as the plane-pending hold
        // below — the peer is already excluded from `gossip_plane_peers`,
        // so there is no overlay view to protect, and a suppressed peer
        // must never receive gossip.
        let upload_class = match stream_type {
            GossipStreamType::Membership => UploadClass::NeverWait,
            GossipStreamType::Bulk => UploadClass::HoldBack,
            GossipStreamType::PubSub => self.upload_cap.classify_pubsub_frame(&data),
        };
        let framed_len = u64::try_from(1 + data.len()).unwrap_or(u64::MAX);
        // Acquire outside `self.node` read lock so holding back Bulk/presence
        // sends never blocks `try_shutdown`'s write lock. PubSub frames
        // attributed to `HoldBack` are pre-paced before the PubSub send timeout
        // and must not block inside `send_to_peer`.
        let reservation = if stream_type == GossipStreamType::Bulk {
            if self.is_reconnect_suppressed(ant_peer.0) || !self.plane_gate_allows(&ant_peer) {
                return Ok(());
            }
            Some(
                self.upload_cap
                    .acquire(UploadClass::HoldBack, framed_len)
                    .await,
            )
        } else {
            None
        };

        {
            let node = self.require_node().await?;
            // #1112 (round 11): bind the policy check to the session it
            // examined. The send below rides THAT generation or none: a
            // connection replaced between the check and the send fails
            // (generation superseded) instead of silently riding the new,
            // unchecked winner.
            let checked_generation = node.current_connection_generation(&ant_peer);
            if self.is_reconnect_suppressed(ant_peer.0)
                || self.seed_pin_rejected_session(&ant_peer).await
                || !self.plane_gate_allows(&ant_peer)
            {
                debug!(
                    "[1/6 network] send: holding {:?} ({} bytes) — peer {:?} is suppressed or not admitted",
                    stream_type,
                    data.len(),
                    peer
                );
                return Ok(());
            }

            // Prepare message: [stream_type_byte | data]
            let mut buf = Vec::with_capacity(1 + data.len());
            buf.push(stream_type.to_byte());
            buf.extend_from_slice(&data);

            // Send via ant-quic Node
            //
            // Do not run `ensure_peer_send_ready` here. A multi-second
            // liveness repair on this path turns healthy gossip degradation
            // into a timeout/log storm. Only the pubsub lane wraps its
            // per-peer sends in its own timeout upstream; the Membership
            // lane is bounded at this seam instead (`MEMBERSHIP_EGRESS_SEND_BOUND`).
            let send = async {
                if dial_pin_table().is_empty() {
                    // #1112 (round 13): generation binding is a pin-era
                    // behaviour. With nothing pinned it guards nothing and
                    // would only turn reconnect-race sends into failures, so
                    // the pre-#1112 plain send stands.
                    node.send(&ant_peer, &buf)
                        .await
                        .map_err(|e| map_gossip_send_error(e, peer))
                } else {
                    match checked_generation {
                        Some(generation) => node
                            .send_on_generation(&ant_peer, generation, &buf)
                            .await
                            .map_err(|e| map_gossip_send_error(e, peer)),
                        // No live session at capture time (#1112 round 12):
                        // the structured PeerNotConnected — the #380 contract
                        // (saorsa evicts on it), never a plain error that
                        // would cool instead of evicting.
                        None => Err(
                            saorsa_gossip_transport::GossipTransportError::PeerNotConnected {
                                peer_id: peer,
                            }
                            .into(),
                        ),
                    }
                }
            };
            let send_result = if stream_type == GossipStreamType::Membership {
                // #1395: a stalled remote (transport ACKing, app not
                // reading) parks `open_uni()` for the connection's
                // lifetime. Fail fast with SendFailed so the dispatcher
                // worker is released; SWIM/HyParView retransmit on their
                // own cadence and SWIM's suspect→dead path owns eviction.
                // debug, not warn: under a sustained stall this fires once
                // per message (#600); the dispatch counters are the
                // lossless record and SWIM warns when it marks the peer.
                match tokio::time::timeout(MEMBERSHIP_EGRESS_SEND_BOUND, send).await {
                    Ok(result) => result,
                    Err(_elapsed) => {
                        debug!(
                            peer = %crate::logging::LogTransportPeerId::from(&ant_peer),
                            bound_ms = MEMBERSHIP_EGRESS_SEND_BOUND.as_millis(),
                            "[1/6 network] membership send exceeded its bound; remote is not reading its gossip streams"
                        );
                        return Err(
                            saorsa_gossip_transport::GossipTransportError::SendFailed {
                                peer_id: peer,
                                source: anyhow::anyhow!(
                                    "membership send exceeded {} ms bound: remote not reading its gossip streams",
                                    MEMBERSHIP_EGRESS_SEND_BOUND.as_millis()
                                ),
                            }
                            .into(),
                        );
                    }
                }
            } else {
                send.await
            };
            send_result?;
            let bytes = buf.len() as u64;
            self.bandwidth.record_sent(BandwidthKind::Gossip, bytes);
            if let Some(reservation) = reservation {
                reservation.commit(bytes);
            } else {
                self.upload_cap.record_sent(upload_class, bytes);
            }

            debug!(
                "[1/6 network] send: {} bytes ({:?}) to peer {:?}",
                buf.len(),
                stream_type,
                peer
            );
        }
        self.note_connection_pool_activity(ant_peer).await;

        Ok(())
    }

    async fn connected_peer_ids(&self) -> Vec<GossipPeerId> {
        // Issue #206: only plane-cleared peers may enter gossip overlay
        // state (membership views, CRDT sync targets).
        self.gossip_plane_peers()
            .await
            .into_iter()
            .map(|peer| ant_to_gossip_peer_id(&peer))
            .collect()
    }

    fn authenticated_session(&self, peer: GossipPeerId) -> Option<AuthenticatedSession> {
        let ant_peer = gossip_to_ant_peer_id(&peer);
        let node_guard = self.node.try_read().ok()?;
        let node = node_guard.as_ref()?;
        Self::current_session_for_peer(
            node,
            &self.authenticated_sessions,
            self.session_registry_cap(),
            &ant_peer,
        )
        .map(|(_, session)| session)
    }

    fn peer_rtt(&self, peer: GossipPeerId) -> Option<Duration> {
        let ant_peer = gossip_to_ant_peer_id(&peer);
        let node_guard = self.node.try_read().ok()?;
        let quic = node_guard.as_ref()?.quic()?;
        let connection = quic
            .inner_endpoint()
            .get_quic_connection(&ant_peer)
            .ok()??;
        if connection.close_reason().is_some() {
            return None;
        }
        Some(connection.rtt())
    }

    async fn send_to_peer_guarded(
        &self,
        peer: GossipPeerId,
        stream_type: saorsa_gossip_transport::GossipStreamType,
        admit: saorsa_gossip_transport::SessionAdmission,
    ) -> anyhow::Result<()> {
        let ant_peer = gossip_to_ant_peer_id(&peer);

        // Capture the exact (ant generation, SG token) before any queue
        // wait: the node read lock below can park behind shutdown's write
        // lock, and ant-quic pins the same generation for stream
        // allocation. Policy is *not* settled here — the authoritative
        // rechecks run inside the post-`open_uni` callback below.
        let (ant_generation, session) = {
            let node = self.require_node().await?;
            Self::current_session_for_peer(
                &node,
                &self.authenticated_sessions,
                self.session_registry_cap(),
                &ant_peer,
            )
            .ok_or_else(|| anyhow::anyhow!("authenticated session unavailable"))?
        };

        // Cheap pre-waits refusal: a suppressed or non-cleared peer fails
        // the same policy the callback enforces, without allocating a
        // stream first. Still an error with zero bytes admitted — guarded
        // egress never silently holds like the ordinary path's `Ok(())`.
        {
            let node = self.require_node().await?;
            if !self.guarded_send_policy_allows(&node, &ant_peer) {
                return Err(anyhow::anyhow!(
                    "gossip plane policy refuses guarded send to peer {:?}",
                    peer
                ));
            }
        }

        // #1964 request 5: the frame exists only inside the admission
        // callback, so the callback notes its length and the send is
        // metered after the write succeeds (a refused admission or a failed
        // write counts nothing).
        let admitted_len = AtomicU64::new(0);
        let default_class = match stream_type {
            GossipStreamType::Membership => UploadClass::NeverWait,
            GossipStreamType::Bulk => UploadClass::HoldBack,
            GossipStreamType::PubSub => UploadClass::ForwardedGossip,
        };
        let admitted_class = std::sync::atomic::AtomicU8::new(default_class as u8);
        {
            let node = self.require_node().await?;
            node.send_on_generation_with_admission(&ant_peer, ant_generation, |actual| {
                let framed = frame_guarded_admission(
                    stream_type,
                    ant_generation,
                    actual,
                    session,
                    Self::current_session_for_peer(
                        &node,
                        &self.authenticated_sessions,
                        self.session_registry_cap(),
                        &ant_peer,
                    ),
                    // Authoritative post-wait recheck (#1112 round 7): the
                    // same policy as the pre-wait refusal, re-read AFTER
                    // the stream waited for credit, so a rejection that
                    // landed during the wait refuses the bytes here.
                    self.guarded_send_policy_allows(&node, &ant_peer),
                    &admit,
                )?;
                if stream_type == GossipStreamType::PubSub && framed.len() > 1 {
                    let class = self.upload_cap.classify_pubsub_frame(&framed[1..]);
                    admitted_class.store(class as u8, Ordering::Relaxed);
                }
                admitted_len.store(
                    u64::try_from(framed.len()).unwrap_or(u64::MAX),
                    Ordering::Relaxed,
                );
                Ok(framed)
            })
            .await
            .map_err(|e| anyhow::anyhow!("guarded send failed: {}", e))?;
        }
        let written = admitted_len.load(Ordering::Relaxed);
        self.bandwidth.record_sent(BandwidthKind::Gossip, written);
        let upload_class = UploadClass::from_u8(admitted_class.load(Ordering::Relaxed));
        self.upload_cap.record_sent(upload_class, written);
        // Match the ordinary send path's pool bookkeeping on success.
        self.note_connection_pool_activity(ant_peer).await;
        Ok(())
    }

    async fn receive_message(
        &self,
    ) -> anyhow::Result<(
        GossipPeerId,
        saorsa_gossip_transport::GossipStreamType,
        bytes::Bytes,
    )> {
        let mut bulk_rx = self.recv_bulk_rx.lock().await;
        let mut membership_rx = self.recv_membership_rx.lock().await;
        let mut pubsub_rx = self.recv_pubsub_rx.lock().await;

        tokio::select! {
            biased;
            msg = bulk_rx.recv() => {
                let payload = msg.ok_or_else(|| anyhow::anyhow!("Bulk receive channel closed"))?;
                self.recv_pump_diagnostics
                    .record_dequeued(GossipStreamType::Bulk, payload.enqueued_at.elapsed());
                Ok((ant_to_gossip_peer_id(&payload.peer_id), GossipStreamType::Bulk, payload.data))
            }
            msg = membership_rx.recv() => {
                let payload = msg.ok_or_else(|| anyhow::anyhow!("Membership receive channel closed"))?;
                self.recv_pump_diagnostics
                    .record_dequeued(GossipStreamType::Membership, payload.enqueued_at.elapsed());
                Ok((ant_to_gossip_peer_id(&payload.peer_id), GossipStreamType::Membership, payload.data))
            }
            msg = pubsub_rx.recv() => {
                let payload = msg.ok_or_else(|| anyhow::anyhow!("PubSub receive channel closed"))?;
                self.recv_pump_diagnostics
                    .record_dequeued(GossipStreamType::PubSub, payload.enqueued_at.elapsed());
                Ok((ant_to_gossip_peer_id(&payload.peer_id), GossipStreamType::PubSub, payload.data))
            }
        }
    }

    async fn receive_message_with_session(
        &self,
    ) -> anyhow::Result<(
        GossipPeerId,
        saorsa_gossip_transport::GossipStreamType,
        bytes::Bytes,
        Option<AuthenticatedSession>,
    )> {
        // Same biased select as `receive_message`; only a PubSub-queued
        // payload carries a stamped token (Bulk/Membership stay `None`),
        // and a token whose peer differs from the dequeued frame is
        // dropped rather than relabelled onto those bytes.
        let mut bulk_rx = self.recv_bulk_rx.lock().await;
        let mut membership_rx = self.recv_membership_rx.lock().await;
        let mut pubsub_rx = self.recv_pubsub_rx.lock().await;

        tokio::select! {
            biased;
            msg = bulk_rx.recv() => {
                let payload = msg.ok_or_else(|| anyhow::anyhow!("Bulk receive channel closed"))?;
                self.recv_pump_diagnostics
                    .record_dequeued(GossipStreamType::Bulk, payload.enqueued_at.elapsed());
                Ok((ant_to_gossip_peer_id(&payload.peer_id), GossipStreamType::Bulk, payload.data, None))
            }
            msg = membership_rx.recv() => {
                let payload = msg.ok_or_else(|| anyhow::anyhow!("Membership receive channel closed"))?;
                self.recv_pump_diagnostics
                    .record_dequeued(GossipStreamType::Membership, payload.enqueued_at.elapsed());
                Ok((ant_to_gossip_peer_id(&payload.peer_id), GossipStreamType::Membership, payload.data, None))
            }
            msg = pubsub_rx.recv() => {
                let payload = msg.ok_or_else(|| anyhow::anyhow!("PubSub receive channel closed"))?;
                self.recv_pump_diagnostics
                    .record_dequeued(GossipStreamType::PubSub, payload.enqueued_at.elapsed());
                let peer = ant_to_gossip_peer_id(&payload.peer_id);
                let session = payload.session.filter(|session| session.peer == peer);
                Ok((peer, GossipStreamType::PubSub, payload.data, session))
            }
        }
    }
    fn local_peer_id(&self) -> GossipPeerId {
        ant_to_gossip_peer_id(&self.peer_id())
    }
}

/// Why a peer disconnected, carried on [`NetworkEvent::PeerDisconnected`].
///
/// The proactive-reconnect scheduler keys off this value: only
/// [`DisconnectReason::Transport`] is eligible for automatic redial. Every
/// other reason records a suppression tombstone (see
/// [`NetworkNode::is_reconnect_suppressed`]) so that a security rejection,
/// capacity eviction, explicit teardown, revocation, or local shutdown is not
/// immediately undone by a redial — the gap flagged in the final independent
/// review ("Proactive reconnect can undo security/eviction decisions").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisconnectReason {
    /// Transport-level close not initiated by the local policy layer: QUIC
    /// idle timeout, remote daemon restart, or network failure. This is the
    /// *only* reason eligible for automatic proactive redial.
    Transport,
    /// A pinned-bootstrap, peer-identity, or inbound-allowlist policy rejected
    /// the peer. Never redial — the peer is untrusted or the wrong identity.
    PolicyRejection,
    /// The connection pool evicted the peer over capacity (LRU/idle). A redial
    /// would immediately churn against the eviction decision.
    PoolEviction,
    /// Explicit operator/API teardown of an otherwise-healthy connection.
    Admin,
    /// The peer's identity was revoked. Never redial.
    Revocation,
    /// Local node shutdown. Redial is meaningless (the node is going away);
    /// the lifecycle listeners also stop on the shutdown token.
    Shutdown,
}

impl DisconnectReason {
    /// Returns `true` iff the proactive-reconnect scheduler may redial a peer
    /// disconnected for this reason.
    #[must_use]
    pub fn reconnect_eligible(self) -> bool {
        matches!(self, Self::Transport)
    }

    /// Returns the suppression-tombstone lifetime for this reason.
    ///
    /// `None` means the tombstone is permanent (the peer must never be
    /// proactively redialed again). `Some(zero)` means the reason does not
    /// suppress at all (only [`DisconnectReason::Transport`]).
    fn suppression_ttl(self) -> Option<Duration> {
        match self {
            // Transport closes are reconnect-eligible; never tombstoned.
            Self::Transport => Some(Duration::ZERO),
            // Security-relevant: permanent suppression.
            Self::PolicyRejection | Self::Revocation | Self::Shutdown => None,
            // Capacity/operator intent: outlive the bounded reconnect backoff
            // window (sum of RECONNECT_BACKOFF_DELAYS + per-attempt dial
            // timeouts) so the proactive task has fully exited before the
            // tombstone expires and no new transport event can re-arm it.
            Self::PoolEviction | Self::Admin => Some(RECONNECT_SUPPRESSION_BOUNDED_TTL),
        }
    }
}

/// How long a bounded suppression tombstone (eviction/admin) stays live.
///
/// Generous relative to the proactive-reconnect backoff window so a tombstoned
/// peer is not re-dialed by a lingering scheduled task. After expiry there is
/// no new disconnect event to re-arm the proactive path, so the peer only
/// returns via explicit demand (send-path reconnect, auto-connect).
const RECONNECT_SUPPRESSION_BOUNDED_TTL: Duration = Duration::from_secs(120);
const FEELER_CLOSE_WINDOW: Duration = Duration::from_secs(15);

/// Reconnect-suppression tombstone for a peer.
#[derive(Debug, Clone, Copy)]
struct ReconnectSuppression {
    reason: DisconnectReason,
    set_at: Instant,
}

impl ReconnectSuppression {
    /// Returns `true` iff this tombstone still blocks proactive redial at
    /// `now`. Permanent reasons never expire; bounded reasons expire after
    /// their TTL.
    fn is_live(&self, now: Instant) -> bool {
        match self.reason.suppression_ttl() {
            None => true,
            Some(ttl) => now.duration_since(self.set_at) < ttl,
        }
    }
}

/// Gossip-plane admission verdict for a peer (issue #292, invariant A).
///
/// Produced by [`NetworkNode::peer_admission`]. `Suppressed` outranks
/// transport truth: a transient QUIC winner (accept-then-close window,
/// in-flight dial answered mid-handshake) is `Suppressed`, never
/// `Admitted`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerAdmission {
    /// Transport-connected, unsuppressed, and plane-allowed: gossip may flow.
    Admitted,
    /// A live reconnect-suppression tombstone exists: no gossip, no dials,
    /// no `PeerConnected` — even while a transient transport connection
    /// exists.
    Suppressed,
    /// Connected and unsuppressed, but the plane is unresolved inside the
    /// 10s plane-legacy grace (issue #206 fail-closed pending).
    PlanePending,
    /// No transport connection.
    NotConnected,
}

/// Returns `true` iff a live suppression tombstone for `peer_id` exists in
/// `map`, pruning an expired bounded tombstone as observed.
///
/// Shared by [`NetworkNode::is_reconnect_suppressed`] and the inbound accept
/// loop: both must observe the exact same liveness semantics or a tombstoned
/// peer could re-enter through whichever path checked the stale copy (#228).
fn reconnect_suppression_is_live(
    map: &Mutex<HashMap<[u8; 32], ReconnectSuppression>>,
    peer_id: [u8; 32],
) -> bool {
    let mut map = match map.lock() {
        Ok(m) => m,
        Err(poisoned) => poisoned.into_inner(),
    };
    reconnect_suppression_is_live_locked(&mut map, peer_id)
}

fn reconnect_suppression_is_live_locked(
    map: &mut HashMap<[u8; 32], ReconnectSuppression>,
    peer_id: [u8; 32],
) -> bool {
    let now = Instant::now();
    let live = map.get(&peer_id).is_some_and(|s| s.is_live(now));
    if !live {
        map.remove(&peer_id);
    }
    live
}

/// Plain transport close for an inbound peer that lost the #292 D gate.
///
/// Never calls [`NetworkNode::suppress_reconnect`]: a refused accept must
/// not refresh an existing tombstone (invariant F).
async fn close_suppressed_inbound(
    node: &LinkNode,
    peer_id: &AntPeerId,
    #[cfg(test)] probe: &Mutex<Option<SuppressedInboundProbe>>,
) {
    #[cfg(test)]
    let pause = probe
        .lock()
        .unwrap()
        .as_mut()
        .filter(|probe| probe.peer == *peer_id)
        .and_then(|probe| probe.close.take());
    #[cfg(test)]
    let closed = if let Some(pause) = pause {
        let _ = pause.reached.send(());
        let _ = pause.resume.await;
        Some(pause.closed)
    } else {
        None
    };
    tracing::warn!(
        target: "x0x::connect",
        origin = "accept",
        peer_id_prefix = %hex_prefix(&peer_id.0, 4),
        "accept closed: inbound connection from reconnect-suppressed peer (issue #292)"
    );
    let result = node.disconnect(peer_id).await;
    #[cfg(test)]
    if let Some(closed) = closed {
        let _ = closed.send(result.is_ok());
    }
    if let Err(e) = result {
        debug!(
            "disconnect of suppressed inbound peer {:?} failed: {}",
            peer_id, e
        );
    }
}

/// Admit an inbound peer only if `peer_id` is not suppressed, holding the
/// suppression map across the liveness check, [`NetworkEvent::PeerConnected`],
/// and connection-pool `note_activity`.
///
/// A concurrent `PolicyRejection` takes the same mutex in
/// [`NetworkNode::suppress_reconnect`]. Holding it here means the tombstone
/// cannot land between the check and either admission side-effect — the
/// accept-then-cache window that leaked `PeerConnected` on issue #292
/// invariant D, and the post-emit pool update that could otherwise
/// reinsert a just-rejected peer or LRU-evict an unrelated one.
///
/// Returns `Some(evicted)` when admitted (caller disconnects LRU victims).
/// Returns `None` when a live tombstone exists: caller must close with
/// [`close_suppressed_inbound`] and skip every other admission side-effect.
#[must_use]
fn try_admit_inbound_peer(
    map: &Mutex<HashMap<[u8; 32], ReconnectSuppression>>,
    event_sender: &broadcast::Sender<NetworkEvent>,
    connection_pool: &ConnectionPool,
    peer_id: [u8; 32],
    address: SocketAddr,
) -> Option<Vec<AntPeerId>> {
    let mut map = match map.lock() {
        Ok(m) => m,
        Err(poisoned) => poisoned.into_inner(),
    };
    if reconnect_suppression_is_live_locked(&mut map, peer_id) {
        return None;
    }
    let _ = event_sender.send(NetworkEvent::PeerConnected { peer_id, address });
    Some(connection_pool.note_activity(ant_quic::PeerId(peer_id)))
}

/// Events emitted by the network node.
#[derive(Debug, Clone)]
pub enum NetworkEvent {
    /// A new peer connected.
    PeerConnected {
        /// The peer's ID.
        peer_id: [u8; 32],
        /// The peer's address.
        address: SocketAddr,
    },

    /// A peer disconnected.
    PeerDisconnected {
        /// The peer's ID.
        peer_id: [u8; 32],
        /// Why the peer disconnected. Drives proactive-reconnect
        /// eligibility: only [`DisconnectReason::Transport`] is redialed.
        reason: DisconnectReason,
    },

    /// NAT type was detected.
    NatTypeDetected {
        /// The detected NAT type.
        nat_type: String,
    },

    /// External address was discovered.
    ExternalAddressDiscovered {
        /// The discovered external address.
        address: SocketAddr,
    },

    /// Connection error occurred.
    ConnectionError {
        /// The peer ID if applicable.
        peer_id: Option<[u8; 32]>,
        /// The error message.
        error: String,
    },
}

/// Map an ant-quic send error onto the gossip-transport error contract.
///
/// `EndpointError::PeerNotFound` is definitive: the peer has no live
/// transport connection (connection-generation replacement, retirement, or
/// never-connected) — the exact stale-snapshot condition of x0x #380. It
/// maps to sg's structured `GossipTransportError::PeerNotConnected` variant
/// so PubSub (sg 0.5.72) evicts the peer from the topic mesh instead of
/// cooling it. sg's sentinel-text fallback would classify the old anyhow
/// wrap too, but the variant is the contract and keeps classification
/// independent of error-rendering details. Every other error happened on a
/// live connection and keeps the historical wrap (and cooling behaviour).
fn map_gossip_send_error(e: ant_quic::NodeError, peer: GossipPeerId) -> anyhow::Error {
    match e {
        ant_quic::NodeError::Endpoint(ant_quic::EndpointError::PeerNotFound(_)) => {
            saorsa_gossip_transport::GossipTransportError::PeerNotConnected { peer_id: peer }.into()
        }
        e => anyhow::anyhow!("send failed: {e}"),
    }
}

#[cfg(test)]
mod map_gossip_send_error_tests {
    use super::*;

    /// x0x #380: PeerNotFound must land as the structured variant — sg 0.5.72
    /// evicts (not cools) on it, and the eviction path must not depend on
    /// error-message text.
    #[test]
    fn peer_not_found_maps_to_peer_not_connected_variant() {
        let peer: GossipPeerId = saorsa_gossip_types::PeerId::new([7; 32]);
        let err = map_gossip_send_error(
            ant_quic::NodeError::Endpoint(ant_quic::EndpointError::PeerNotFound(ant_quic::PeerId(
                [7; 32],
            ))),
            peer,
        );
        let transport_error = err
            .downcast_ref::<saorsa_gossip_transport::GossipTransportError>()
            .expect("PeerNotFound must map to the structured transport variant");
        assert!(transport_error.is_peer_not_connected());
        match transport_error {
            saorsa_gossip_transport::GossipTransportError::PeerNotConnected { peer_id } => {
                assert_eq!(*peer_id, peer);
            }
            other => panic!("expected PeerNotConnected, got {other:?}"),
        }
    }

    /// Errors on a live connection keep the anyhow wrap and must NOT
    /// classify as not-connected: sg cools them as before (#380 requires
    /// eviction to mask only truly-unconnected peers).
    #[test]
    fn live_connection_error_keeps_anyhow_wrap() {
        let peer: GossipPeerId = saorsa_gossip_types::PeerId::new([8; 32]);
        let err = map_gossip_send_error(
            ant_quic::NodeError::Endpoint(ant_quic::EndpointError::Connection(
                "reset by peer".to_string(),
            )),
            peer,
        );
        assert!(
            err.downcast_ref::<saorsa_gossip_transport::GossipTransportError>()
                .is_none(),
            "live-connection errors must keep the anyhow wrap"
        );
    }
}

/// Pure receive-provenance and guarded-admission tests for the SG session
/// seam. These exercise the decision helpers only — no sockets, no Node.
#[cfg(test)]
mod session_provenance_tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::sync::atomic::AtomicUsize;

    fn token(generation: u64) -> AuthenticatedSession {
        AuthenticatedSession {
            peer: GossipPeerId::new([9; 32]),
            generation,
        }
    }

    #[test]
    fn old_queued_generation_stays_old_across_reconnect() {
        // Frame read on generation 5; a reconnect (now 6) happened before
        // the stamp completed. The frame must NOT inherit generation 6's
        // token — provenance becomes None, not a relabel.
        assert_eq!(
            stamped_receive_session(5, Some(5), Some((5, token(41))), Some(6)),
            None
        );
        // Reconnect observed before registry resolution: equally refused.
        assert_eq!(
            stamped_receive_session(5, Some(6), Some((6, token(42))), Some(6)),
            None
        );
    }

    #[test]
    fn sentinel_or_unknown_source_generation_is_none() {
        // ant-quic's u64::MAX sentinel denotes constrained / pre-auth
        // ingress and must never authorize a session.
        assert_eq!(
            stamped_receive_session(
                STALE_GENERATION_SENTINEL,
                Some(STALE_GENERATION_SENTINEL),
                Some((STALE_GENERATION_SENTINEL, token(1))),
                Some(STALE_GENERATION_SENTINEL),
            ),
            None
        );
        // Unknown / evicted registry entry: no token.
        assert_eq!(stamped_receive_session(3, Some(3), None, Some(3)), None);
        // No live connection at all.
        assert_eq!(stamped_receive_session(3, None, None, None), None);
    }

    #[test]
    fn matching_source_generation_keeps_enqueued_token_identity() {
        let enqueued = token(77);
        let resolved = stamped_receive_session(5, Some(5), Some((5, enqueued)), Some(5))
            .expect("live matching generation resolves to the enqueued token");
        assert_eq!(resolved, enqueued);
        // A registry entry minted for a *different* ant generation cannot
        // vouch for this frame.
        assert_eq!(
            stamped_receive_session(5, Some(5), Some((6, token(78))), Some(5)),
            None
        );
    }

    #[test]
    fn frame_guarded_admission_refuses_generation_change_without_admitting() {
        let calls = Arc::new(AtomicUsize::new(0));
        let admit: saorsa_gossip_transport::SessionAdmission = {
            let calls = Arc::clone(&calls);
            Arc::new(move |_| {
                calls.fetch_add(1, Ordering::Relaxed);
                Ok(Bytes::from_static(b"payload"))
            })
        };
        let err = frame_guarded_admission(
            GossipStreamType::PubSub,
            5,
            6,
            token(1),
            Some((6, token(2))),
            true,
            &admit,
        )
        .unwrap_err();
        assert!(
            matches!(err, ant_quic::EndpointError::Connection(_)),
            "generation change must be a connection refusal, got {err:?}"
        );
        assert_eq!(calls.load(Ordering::Relaxed), 0, "admit must not run");
    }

    #[test]
    fn frame_guarded_admission_refuses_session_change_without_admitting() {
        let calls = Arc::new(AtomicUsize::new(0));
        let admit: saorsa_gossip_transport::SessionAdmission = {
            let calls = Arc::clone(&calls);
            Arc::new(move |_| {
                calls.fetch_add(1, Ordering::Relaxed);
                Ok(Bytes::from_static(b"payload"))
            })
        };
        // Same ant generation, but the registry now holds a different SG
        // token (connection was replaced under the same generation number):
        // the queued token is stale.
        let err = frame_guarded_admission(
            GossipStreamType::Bulk,
            5,
            5,
            token(1),
            Some((5, token(2))),
            true,
            &admit,
        )
        .unwrap_err();
        assert!(matches!(err, ant_quic::EndpointError::Connection(_)));
        assert_eq!(calls.load(Ordering::Relaxed), 0, "admit must not run");
    }

    #[test]
    fn frame_guarded_admission_refuses_policy_change_without_admitting() {
        let calls = Arc::new(AtomicUsize::new(0));
        let admit: saorsa_gossip_transport::SessionAdmission = {
            let calls = Arc::clone(&calls);
            Arc::new(move |_| {
                calls.fetch_add(1, Ordering::Relaxed);
                Ok(Bytes::from_static(b"payload"))
            })
        };
        // Generation and session intact, but the peer became suppressed or
        // lost plane clearance while the send waited.
        let err = frame_guarded_admission(
            GossipStreamType::PubSub,
            5,
            5,
            token(1),
            Some((5, token(1))),
            false,
            &admit,
        )
        .unwrap_err();
        assert!(matches!(err, ant_quic::EndpointError::Connection(_)));
        assert_eq!(calls.load(Ordering::Relaxed), 0, "admit must not run");
    }

    #[test]
    fn frame_guarded_admission_propagates_admit_refusal_as_error() {
        let admit: saorsa_gossip_transport::SessionAdmission =
            Arc::new(|_| anyhow::bail!("SG refused the session"));
        let err = frame_guarded_admission(
            GossipStreamType::PubSub,
            5,
            5,
            token(1),
            Some((5, token(1))),
            true,
            &admit,
        )
        .unwrap_err();
        let ant_quic::EndpointError::Connection(reason) = err else {
            panic!("admit refusal must surface as a connection error");
        };
        assert_eq!(reason, "SG refused the session");
    }
    #[test]
    fn frame_guarded_admission_prepends_stream_byte_after_checks() {
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let expected = token(1);
        let admit: saorsa_gossip_transport::SessionAdmission = {
            let calls = Arc::clone(&calls);
            let seen = Arc::clone(&seen);
            Arc::new(move |session| {
                calls.fetch_add(1, Ordering::Relaxed);
                seen.lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(session);
                Ok(Bytes::from_static(b"payload"))
            })
        };
        let framed = frame_guarded_admission(
            GossipStreamType::PubSub,
            5,
            5,
            expected,
            Some((5, expected)),
            true,
            &admit,
        )
        .unwrap();
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert_eq!(
            framed,
            std::iter::once(GossipStreamType::PubSub.to_byte())
                .chain(b"payload".iter().copied())
                .collect::<Vec<u8>>()
        );
        let observed = seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(*observed, vec![expected]);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use saorsa_gossip_transport::GossipTransport;

    /// Explicit test-only network config (#417/#337): loopback bind, no
    /// seeds, discovery/port-mapping off. Still a real socket constructor.
    fn test_network_config() -> NetworkConfig {
        NetworkConfig {
            bind_addr: Some("127.0.0.1:0".parse().expect("loopback addr literal")),
            bootstrap_nodes: Vec::new(),
            mdns_enabled: false,
            port_mapping_enabled: false,
            ..NetworkConfig::default()
        }
    }

    fn test_ant_peer(byte: u8) -> AntPeerId {
        ant_quic::PeerId([byte; 32])
    }

    // #1964 request 5 ------------------------------------------------------

    /// #2879: a live-only send fails without a connection instead of dialling,
    /// and a delivered one leaves the pool's last-used time alone.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn live_only_send_never_dials_or_refreshes_the_pool() {
        let plane = "issue2879-live-only";
        let fabric = sim::SimFabric::new(2879);
        sim::register(plane, &fabric);
        let config = |host: u8| NetworkConfig {
            bind_addr: Some(SocketAddr::from(([198, 18, 0, host], 5483))),
            network_id: Some(plane.to_string()),
            bootstrap_nodes: Vec::new(),
            mdns_enabled: false,
            port_mapping_enabled: false,
            ..NetworkConfig::default()
        };
        let a = NetworkNode::new(config(1), None, None).await.unwrap();
        let b = NetworkNode::new(config(2), None, None).await.unwrap();
        let peer_b = b.peer_id();
        let sender = [7u8; 32];
        let frame = crate::typing::encode_typing(true);

        assert!(a
            .send_direct_live_only(&peer_b, &sender, &frame)
            .await
            .is_err());
        assert!(!a.is_connected(&peer_b).await);
        assert_eq!(a.bandwidth_usage().sent_bytes.direct, 0);

        a.connect_addr(SocketAddr::from(([198, 18, 0, 2], 5483)))
            .await
            .unwrap();
        let last_used = |node: &NetworkNode| {
            let pool = node.connection_pool.inner.lock().unwrap();
            pool.peers.get(&peer_b).map(|entry| entry.last_used)
        };
        let before = last_used(&a);
        assert!(before.is_some());
        a.send_direct_live_only(&peer_b, &sender, &frame)
            .await
            .unwrap();
        assert_eq!(last_used(&a), before);
        let (_, received) = tokio::time::timeout(Duration::from_secs(5), b.recv_direct())
            .await
            .expect("the frame arrives")
            .expect("the direct channel stays open");
        assert_eq!(&received[32..], &frame[..]);
        a.shutdown().await;
        b.shutdown().await;
    }

    /// #1964 request 5: the transport funnels meter real frames. A direct
    /// DM and a relayed-DM frame crossing the simulated fabric must move
    /// both nodes' counters by the exact framed length, under the right
    /// kinds, with the receiving side metered at the wire edge no matter
    /// what the downstream parse does with the payload.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn bandwidth_counters_track_frames_over_the_sim_fabric() {
        let plane = "issue1964-bandwidth-meter";
        let fabric = sim::SimFabric::new(1964);
        sim::register(plane, &fabric);
        let config = |host: u8| NetworkConfig {
            bind_addr: Some(SocketAddr::from(([198, 18, 0, host], 5483))),
            network_id: Some(plane.to_string()),
            bootstrap_nodes: Vec::new(),
            mdns_enabled: false,
            port_mapping_enabled: false,
            ..NetworkConfig::default()
        };
        let a = NetworkNode::new(config(1), None, None).await.unwrap();
        let b = NetworkNode::new(config(2), None, None).await.unwrap();
        let peer_b = a
            .connect_addr(SocketAddr::from(([198, 18, 0, 2], 5483)))
            .await
            .unwrap();
        assert_eq!(peer_b, b.peer_id());

        let sender = [7u8; 32];
        let payload = b"issue-1964-metering-payload".to_vec();
        let framed = u64::try_from(1 + 32 + payload.len()).unwrap_or(u64::MAX);

        // Direct DM frame: [0x10][sender: 32][payload].
        let before_a = a.bandwidth_usage();
        let before_b = b.bandwidth_usage();
        a.send_direct(&peer_b, &sender, &payload).await.unwrap();
        let (_peer, received) = tokio::time::timeout(Duration::from_secs(5), b.recv_direct())
            .await
            .expect("the direct frame arrives")
            .expect("the direct channel stays open");
        assert_eq!(&received[..32], &sender[..]);
        let after_a = a.bandwidth_usage();
        let after_b = b.bandwidth_usage();
        assert_eq!(
            after_a.sent_bytes.direct - before_a.sent_bytes.direct,
            framed,
            "the sender meters the framed DM length under `direct`"
        );
        assert_eq!(after_a.sent_bytes.gossip, before_a.sent_bytes.gossip);
        assert_eq!(
            after_b.received_bytes.direct - before_b.received_bytes.direct,
            framed,
            "the receiver meters the same frame at the demux"
        );

        // Relayed-DM frame: [0x11] rides `relay` on both sides. The body is
        // deliberately NOT a valid RelayedDm postcard: the demux meters the
        // frame before the parse, so the rx count holds even when the frame
        // is then dropped as malformed.
        let before_a = a.bandwidth_usage();
        let before_b = b.bandwidth_usage();
        a.send_direct_typed(
            &peer_b,
            &sender,
            RELAYED_DM_STREAM_TYPE,
            &payload,
            BandwidthKind::Relay,
        )
        .await
        .unwrap();
        assert_eq!(
            a.bandwidth_usage().sent_bytes.relay - before_a.sent_bytes.relay,
            framed,
            "the relayed frame is metered under `relay` on send"
        );
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let received_relay = b.bandwidth_usage().received_bytes.relay;
            if received_relay - before_b.received_bytes.relay >= framed {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the relayed frame was never metered on the receive side"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[tokio::test]
    async fn upload_cap_pubsub_holdback_frame_does_not_await_in_send_to_peer() {
        use saorsa_gossip_transport::GossipTransport;

        let plane = "issue2152-pubsub-holdback-no-await";
        let fabric = sim::SimFabric::new(2152);
        sim::register(plane, &fabric);
        let config = |host: u8, cap: Option<f64>| NetworkConfig {
            bind_addr: Some(SocketAddr::from(([198, 18, 2, host], 5483))),
            network_id: Some(plane.to_string()),
            bootstrap_nodes: Vec::new(),
            mdns_enabled: false,
            port_mapping_enabled: false,
            max_upload_mbps: cap,
            ..NetworkConfig::default()
        };
        let a = NetworkNode::new(config(1, Some(0.5)), None, None)
            .await
            .unwrap();
        let _b = NetworkNode::new(config(2, None), None, None).await.unwrap();
        let peer_b = a
            .connect_addr(SocketAddr::from(([198, 18, 2, 2], 5483)))
            .await
            .unwrap();
        let gossip_b = ant_to_gossip_peer_id(&peer_b);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while !a.plane_gate_allows(&peer_b) {
            assert!(
                tokio::time::Instant::now() < deadline,
                "plane gate never cleared for sim peer"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        a.upload_cap().record_sent(UploadClass::NeverWait, 200_000);
        let payload = vec![0x42u8; 256];
        let payload_hash = *blake3::hash(&payload).as_bytes();
        a.upload_cap()
            .record_local_publish_class(payload_hash, UploadClass::HoldBack);

        let mut header = saorsa_gossip_types::MessageHeader::new(
            saorsa_gossip_types::TopicId::from_entity(b"x0x/dm/v1/inbox/peer"),
            saorsa_gossip_types::MessageKind::Eager,
            10,
        );
        header.seal_payload_hash(Some(&payload));
        let msg = saorsa_gossip_pubsub::GossipMessage {
            header,
            payload: Some(bytes::Bytes::from(payload)),
            signature: Vec::new(),
            public_key: Vec::new(),
        };
        let frame = bytes::Bytes::from(postcard::to_stdvec(&msg).expect("encode"));
        assert_eq!(
            a.upload_cap().classify_pubsub_frame(&frame),
            UploadClass::HoldBack,
            "encoded PubSub frame must classify as HoldBack"
        );
        let expected_bytes = u64::try_from(1 + frame.len()).unwrap_or(u64::MAX);
        let gossip_before = a.bandwidth_usage().sent_bytes.gossip;

        let started = Instant::now();
        a.send_to_peer(gossip_b, GossipStreamType::PubSub, frame)
            .await
            .expect("pubsub send succeeds");
        assert!(
            started.elapsed() < Duration::from_millis(100),
            "PubSub frame attributed to HoldBack must not await inside send_to_peer"
        );
        assert_eq!(
            a.bandwidth_usage().sent_bytes.gossip - gossip_before,
            expected_bytes,
            "send_to_peer must actually write the PubSub frame (status={:?})",
            a.upload_cap_status().sent_bytes
        );
        assert_eq!(a.upload_cap_status().sent_bytes.hold_back, expected_bytes);
    }

    /// #1964 request 5 (#2000 review): a guarded gossip send is metered
    /// only after the write succeeds. A refused admission sends no bytes
    /// and counts none; an admitted frame counts its framed length once on
    /// the sender and once at the receiver's demux.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn bandwidth_guarded_gossip_send_counts_only_written_frames() {
        let plane = "issue1964-bandwidth-guarded";
        let fabric = sim::SimFabric::new(19641);
        sim::register(plane, &fabric);
        let config = |host: u8| NetworkConfig {
            bind_addr: Some(SocketAddr::from(([198, 18, 0, host], 5483))),
            network_id: Some(plane.to_string()),
            bootstrap_nodes: Vec::new(),
            mdns_enabled: false,
            port_mapping_enabled: false,
            ..NetworkConfig::default()
        };
        let a = NetworkNode::new(config(1), None, None).await.unwrap();
        let b = NetworkNode::new(config(2), None, None).await.unwrap();
        let peer_b = a
            .connect_addr(SocketAddr::from(([198, 18, 0, 2], 5483)))
            .await
            .unwrap();
        let gossip_b = ant_to_gossip_peer_id(&peer_b);
        let payload = b"issue-1964-guarded-gossip".to_vec();
        let framed = u64::try_from(1 + payload.len()).unwrap_or(u64::MAX);

        // Refused admission: the callback runs, produces no bytes, and the
        // meter stays still. Retry until the plane gate clears so the
        // refusal comes from the admission itself.
        let refuse: saorsa_gossip_transport::SessionAdmission =
            Arc::new(|_session| Err(anyhow::anyhow!("refused by the test")));
        let before = a.bandwidth_usage().sent_bytes.gossip;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let err = a
                .send_to_peer_guarded(gossip_b, GossipStreamType::PubSub, Arc::clone(&refuse))
                .await
                .unwrap_err();
            if err.to_string().contains("refused by the test") {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the guarded send never reached the admission callback: {err}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            a.bandwidth_usage().sent_bytes.gossip,
            before,
            "a refused guarded send counts nothing"
        );

        // Admitted frame: counted once, after the write, by framed length.
        let admit: saorsa_gossip_transport::SessionAdmission = {
            let payload = bytes::Bytes::from(payload.clone());
            Arc::new(move |_session| Ok(payload.clone()))
        };
        let before_b = b.bandwidth_usage().received_bytes.gossip;
        a.send_to_peer_guarded(gossip_b, GossipStreamType::PubSub, admit)
            .await
            .unwrap();
        assert_eq!(
            a.bandwidth_usage().sent_bytes.gossip - before,
            framed,
            "the written guarded frame is metered once under `gossip`"
        );
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while b.bandwidth_usage().received_bytes.gossip - before_b < framed {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the guarded frame was never metered on the receive side"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn bandwidth_meters_sent_plane_hellos_as_other() {
        let plane = "issue1964-bandwidth-hello";
        let fabric = sim::SimFabric::new(19642);
        sim::register(plane, &fabric);
        let config = |host: u8| NetworkConfig {
            bind_addr: Some(SocketAddr::from(([198, 18, 0, host], 5483))),
            network_id: Some(plane.to_string()),
            bootstrap_nodes: Vec::new(),
            mdns_enabled: false,
            port_mapping_enabled: false,
            ..NetworkConfig::default()
        };
        let a = NetworkNode::new(config(1), None, None).await.unwrap();
        let b = NetworkNode::new(config(2), None, None).await.unwrap();
        assert_eq!(a.bandwidth_usage().sent_bytes.other, 0);
        a.connect_addr(SocketAddr::from(([198, 18, 0, 2], 5483)))
            .await
            .unwrap();

        let hello = u64::try_from(build_plane_hello_frame(plane).len()).unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let sent = a.bandwidth_usage().sent_bytes.other;
            let received = b.bandwidth_usage().received_bytes.other;
            if sent >= hello && received >= hello {
                assert_eq!(sent % hello, 0, "only whole hello frames are counted");
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "plane hello not metered: a sent {sent} other bytes, b received {received}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[test]
    fn bandwidth_kind_follows_the_frame_type_byte() {
        for lane in [
            saorsa_gossip_transport::GossipStreamType::PubSub,
            saorsa_gossip_transport::GossipStreamType::Membership,
            saorsa_gossip_transport::GossipStreamType::Bulk,
        ] {
            assert_eq!(
                bandwidth_kind_from_type_byte(lane.to_byte()),
                BandwidthKind::Gossip
            );
        }
        assert_eq!(
            bandwidth_kind_from_type_byte(DIRECT_MESSAGE_STREAM_TYPE),
            BandwidthKind::Direct
        );
        assert_eq!(
            bandwidth_kind_from_type_byte(RELAYED_DM_STREAM_TYPE),
            BandwidthKind::Relay
        );
        assert_eq!(
            bandwidth_kind_from_type_byte(PLANE_HELLO_STREAM_TYPE),
            BandwidthKind::Other
        );
        assert_eq!(bandwidth_kind_from_type_byte(0xEE), BandwidthKind::Other);
    }

    // #1380 RC5 -----------------------------------------------------------

    /// RC5 #1380 (P2): a configured v4-mapped seed address is the same
    /// seed as the plain IPv4 form the connection table reports.
    /// `connect_addr` normalizes mapped dials (#484), so the join dials
    /// the plain form and the sim fabric reports the seed's plain bind
    /// address; the configured mapped alias missed the exact match at
    /// dca38a76 and a healthy seeded node read `(1, 0)` — degraded past
    /// the 120 s grace. Runtime-RED at dca38a76, where this test's
    /// `seed_reachability` call returns `(1, 0)` after a successful join.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn a_configured_mapped_seed_counts_as_reachable_after_a_join_dial() {
        let plane = "issue1380-rc5-seed-mapped";
        let fabric = sim::SimFabric::new(1381);
        sim::register(plane, &fabric);
        let config = |host: u8, seeds: Vec<SocketAddr>| NetworkConfig {
            bind_addr: Some(SocketAddr::from(([198, 18, 0, host], 5483))),
            network_id: Some(plane.to_string()),
            bootstrap_nodes: seeds,
            mdns_enabled: false,
            port_mapping_enabled: false,
            ..NetworkConfig::default()
        };
        let seed_alias: SocketAddr = "[::ffff:198.18.0.2]:5483".parse().unwrap();
        let seed = NetworkNode::new(config(2, Vec::new()), None, None)
            .await
            .unwrap();
        let joiner = NetworkNode::new(config(1, vec![seed_alias]), None, None)
            .await
            .unwrap();

        // Before the join: configured, not reachable.
        assert_eq!(joiner.seed_reachability().await, (1, 0));

        // The join-path dial: `connect_addr` normalizes the mapped alias
        // to the plain form (`seed_addr`) before dialing (#484), as join
        // phase 2 would.
        let seed_peer = joiner.connect_addr(seed_alias).await.unwrap();
        assert_eq!(seed_peer, seed.peer_id());

        let (configured, connected) = joiner.seed_reachability().await;
        assert_eq!(
            (configured, connected),
            (1, 1),
            "a configured mapped alias must count once the connection exists"
        );

        joiner.try_shutdown().await.unwrap();
        seed.try_shutdown().await.unwrap();
    }

    /// RC5 #1380 (P2): the pure core of `seed_reachability` — every alias
    /// pairing of one seed must match, equivalent configured aliases must
    /// de-duplicate, and ports/native IPv6 keep seeds distinct. Fails at
    /// dca38a76 (compile: `count_reachable_seeds` is the fix's seam).
    #[test]
    fn seed_alias_forms_match_and_deduplicate() {
        let plain: SocketAddr = "198.18.0.2:5483".parse().unwrap();
        let mapped: SocketAddr = "[::ffff:198.18.0.2]:5483".parse().unwrap();
        let other_port: SocketAddr = "198.18.0.2:443".parse().unwrap();
        let native_v6: SocketAddr = "[2001:db8::2]:5483".parse().unwrap();

        // Configured mapped, observed plain (the #484 dial-normalized case).
        assert_eq!(count_reachable_seeds(&[mapped], &[plain]), (1, 1));
        // Observed mapped, configured plain (ant-quic reporting a mapped peer).
        assert_eq!(count_reachable_seeds(&[plain], &[mapped]), (1, 1));
        // Equivalent aliases configure one seed; connections to either
        // form count it once, not twice.
        assert_eq!(
            count_reachable_seeds(&[plain, mapped], &[plain, mapped]),
            (1, 1)
        );

        // Ports and native IPv6 keep seed identities distinct.
        assert_eq!(
            count_reachable_seeds(&[plain, other_port], &[plain]),
            (2, 1)
        );
        assert_eq!(count_reachable_seeds(&[native_v6], &[native_v6]), (1, 1));
        assert_eq!(count_reachable_seeds(&[plain], &[native_v6]), (1, 0));

        // No transport / no connections: configured seeds, none reachable.
        assert_eq!(count_reachable_seeds(&[plain], &[]), (1, 0));
        assert_eq!(count_reachable_seeds(&[], &[plain]), (0, 0));
    }

    #[test]
    fn pubsub_signer_is_bound_to_transport_machine_not_agent_identity() {
        let (machine_public, machine_secret) =
            ant_quic::generate_ml_dsa_keypair().expect("machine keypair");
        let (agent_public, agent_secret) =
            ant_quic::generate_ml_dsa_keypair().expect("distinct agent keypair");
        let machine_peer_id = ant_quic::derive_peer_id_from_public_key(&machine_public);

        let signer = bound_transport_signing_key(machine_peer_id, &machine_public, &machine_secret)
            .expect("matching transport signer");
        assert_eq!(
            format!("{:?}", TransportSigningKey(Arc::new(signer.clone()))),
            "TransportSigningKey([redacted])"
        );
        assert_eq!(signer.peer_id().to_bytes(), machine_peer_id.0);
        let signature = signer.sign(b"application frame").expect("sign frame");
        assert!(saorsa_gossip_identity::MlDsaKeyPair::verify(
            machine_public.as_bytes(),
            b"application frame",
            &signature,
        )
        .expect("verify against transport public key"));

        assert!(
            bound_transport_signing_key(machine_peer_id, &agent_public, &agent_secret).is_err(),
            "an agent key must not impersonate the transport machine"
        );
        assert!(
            bound_transport_signing_key(machine_peer_id, &machine_public, &agent_secret).is_err(),
            "a transport public key paired with an unrelated secret must fail"
        );
    }

    #[tokio::test]
    async fn shutdown_coordinator_runs_once_and_shares_success() {
        let coordinator = Arc::new(NetworkShutdownCoordinator::new());
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let release = Arc::new(tokio::sync::Notify::new());
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();

        let first_coordinator = Arc::clone(&coordinator);
        let first_calls = Arc::clone(&calls);
        let first_release = Arc::clone(&release);
        let first = tokio::spawn(async move {
            first_coordinator
                .run(async move {
                    first_calls.fetch_add(1, Ordering::SeqCst);
                    let _ = started_tx.send(());
                    first_release.notified().await;
                    Ok(())
                })
                .await
        });
        started_rx.await.expect("shutdown worker started");

        let second_coordinator = Arc::clone(&coordinator);
        let second_calls = Arc::clone(&calls);
        let mut second = Box::pin(second_coordinator.run(async move {
            second_calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }));
        assert!(
            futures::poll!(second.as_mut()).is_pending(),
            "a second caller that has actually polled must wait for first-call custody"
        );
        release.notify_one();

        first
            .await
            .expect("first caller joins")
            .expect("first success");
        second.await.expect("second caller observes shared success");
        coordinator
            .run(async { Err("must not run".to_string()) })
            .await
            .expect("later caller observes terminal success");
        assert_eq!(calls.load(Ordering::SeqCst), 1, "one shutdown worker");
    }

    #[tokio::test]
    async fn shutdown_coordinator_persists_failure_for_every_caller() {
        let coordinator = NetworkShutdownCoordinator::new();
        let first = coordinator
            .run(async { Err("injected release failure".to_string()) })
            .await
            .expect_err("first caller receives release failure");
        let second = coordinator
            .run(async { Ok(()) })
            .await
            .expect_err("consumed node cannot become later success");
        assert!(first.to_string().contains("injected release failure"));
        assert_eq!(first.to_string(), second.to_string());
    }

    #[tokio::test]
    async fn shutdown_coordinator_keeps_custody_after_initiator_cancellation() {
        let coordinator = Arc::new(NetworkShutdownCoordinator::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let caller_coordinator = Arc::clone(&coordinator);
        let caller_release = Arc::clone(&release);
        let caller = tokio::spawn(async move {
            caller_coordinator
                .run(async move {
                    let _ = started_tx.send(());
                    caller_release.notified().await;
                    Err("release failed after caller cancellation".to_string())
                })
                .await
        });
        started_rx.await.expect("shutdown worker started");
        caller.abort();
        let _ = caller.await;
        release.notify_one();

        let error = coordinator
            .run(async { Ok(()) })
            .await
            .expect_err("later caller receives detached worker result");
        assert!(error
            .to_string()
            .contains("release failed after caller cancellation"));
    }

    fn session_registry_len(node: &NetworkNode) -> usize {
        node.authenticated_sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .peers
            .len()
    }

    /// #1277: a guarded gossip send that passed `require_node` before
    /// teardown started, and resolves its session after the teardown worker
    /// cleared the registry, must not put the still-open connection back.
    ///
    /// Inert: both nodes run on the W3-H simulation fabric (no socket). The
    /// test-only pause holds the worker between the registry clear and the
    /// transport shutdown, and the racing step runs in that window. It is
    /// the first step of `send_to_peer_guarded`: resolve the session with
    /// the `LinkNode` clone that `require_node` returned.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn issue1277_send_racing_teardown_cannot_reinsert_a_session() {
        let plane = "issue1277-registry-teardown";
        let fabric = sim::SimFabric::new(1277);
        sim::register(plane, &fabric);
        let config = |host: u8| NetworkConfig {
            bind_addr: Some(SocketAddr::from(([198, 18, 0, host], 5483))),
            network_id: Some(plane.to_string()),
            bootstrap_nodes: Vec::new(),
            mdns_enabled: false,
            port_mapping_enabled: false,
            ..NetworkConfig::default()
        };
        let a = NetworkNode::new(config(1), None, None).await.unwrap();
        let b = NetworkNode::new(config(2), None, None).await.unwrap();
        let peer_b = a
            .connect_addr(SocketAddr::from(([198, 18, 0, 2], 5483)))
            .await
            .unwrap();
        assert_eq!(peer_b, b.peer_id());

        // The send task: `require_node` passes before teardown starts, and
        // the session it resolves now is minted into the registry.
        let held = a.require_node().await.unwrap();
        let cap = a.session_registry_cap();
        assert!(
            NetworkNode::current_session_for_peer(&held, &a.authenticated_sessions, cap, &peer_b)
                .is_some(),
            "the live simulated connection mints a session before teardown"
        );
        assert_eq!(session_registry_len(&a), 1);

        let (cleared_tx, cleared_rx) = tokio::sync::oneshot::channel();
        let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
        a.pause_shutdown_after_registry_clear_for_test(cleared_tx, resume_rx);
        let shutdown = tokio::spawn({
            let a = a.clone();
            async move { a.try_shutdown().await }
        });
        tokio::time::timeout(Duration::from_secs(30), cleared_rx)
            .await
            .expect("teardown reached the registry clear in time")
            .expect("teardown worker reports the clear");
        assert_eq!(
            session_registry_len(&a),
            0,
            "the teardown worker cleared the registry"
        );

        // The race: the send resolves its session between the clear and
        // the transport shutdown. Its connection is still open.
        assert!(
            held.session_connection(&peer_b)
                .is_some_and(|connection| !connection.is_closed()),
            "the held link still reports the open connection in the window"
        );
        let raced =
            NetworkNode::current_session_for_peer(&held, &a.authenticated_sessions, cap, &peer_b);
        let in_window = session_registry_len(&a);
        resume_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(30), shutdown)
            .await
            .expect("teardown finished in time")
            .expect("teardown task joins")
            .expect("teardown succeeds");
        drop(held);

        assert_eq!(
            session_registry_len(&a),
            0,
            "no session handle may outlive network teardown"
        );
        assert_eq!(
            in_window, 0,
            "an insert after the teardown clear must be refused"
        );
        assert!(
            raced.is_none(),
            "a registry whose teardown has started must not resolve a session"
        );
        b.try_shutdown().await.unwrap();
    }

    /// #1403 fixture: two nodes on one plane of the W3-H simulation fabric
    /// (no socket). A fault rule drops every plane hello, so each node sees
    /// the other as a legacy peer: only the legacy grace can admit it.
    async fn issue1403_legacy_pair(
        plane: &str,
        seed: u64,
    ) -> (Arc<sim::SimFabric>, NetworkNode, NetworkNode, SocketAddr) {
        let fabric = sim::SimFabric::new(seed);
        fabric.add_rule(|write| {
            if write.lane.class == sim::LaneClass::PlaneHello {
                sim::Fault::Drop
            } else {
                sim::Fault::Pass
            }
        });
        sim::register(plane, &fabric);
        let config = |host: u8| NetworkConfig {
            bind_addr: Some(SocketAddr::from(([198, 18, 0, host], 5483))),
            network_id: Some(plane.to_string()),
            bootstrap_nodes: Vec::new(),
            mdns_enabled: false,
            port_mapping_enabled: false,
            ..NetworkConfig::default()
        };
        let a = NetworkNode::new(config(1), None, None).await.unwrap();
        let b = NetworkNode::new(config(2), None, None).await.unwrap();
        (fabric, a, b, SocketAddr::from(([198, 18, 0, 2], 5483)))
    }

    /// Let the background tasks (the plane gatekeeper) apply the events
    /// that are already queued. Virtual time; the fabric is in memory.
    async fn issue1403_settle() {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    fn issue1403_plane_entry(node: &NetworkNode, peer: &AntPeerId) -> Option<PlanePeerState> {
        node.plane_peers.lock().unwrap().get(peer).copied()
    }

    /// Move the start of a pending legacy-grace clock back by `by`. The gate
    /// uses `std::time::Instant`, which paused tokio time does not move.
    fn issue1403_backdate_clock(node: &NetworkNode, peer: &AntPeerId, by: Duration) {
        let mut map = node.plane_peers.lock().unwrap();
        if let Some(PlanePeerState::Pending { since, .. }) = map.get_mut(peer) {
            *since = since.checked_sub(by).expect("std Instant moves back 11 s");
        }
    }

    /// #1403 (RED on main): the legacy-grace clock belongs to one connection
    /// generation. x0x emits `PeerConnected` after the dial returns, so the
    /// gatekeeper can apply it after the `Closed` of that connection. That
    /// late event must not start a clock that the next generation inherits.
    ///
    /// Before the fix, the late event put `Pending { since: now }` with no
    /// live connection, and generation 2 read `Admitted` at once: no hello
    /// and no 10 s on generation 2.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn issue1403_late_peer_connected_clock_does_not_admit_the_next_generation() {
        let plane = "issue1403-late-peer-connected";
        let (_fabric, a, b, b_addr) = issue1403_legacy_pair(plane, 1403).await;

        // Generation 1: connect, let the gatekeeper see it, then close it.
        let peer_b = a.connect_addr(b_addr).await.unwrap();
        assert_eq!(peer_b, b.peer_id());
        issue1403_settle().await;
        let first = a
            .try_connection_generation(&peer_b)
            .unwrap()
            .expect("generation 1 is live");
        a.disconnect(&peer_b).await.unwrap();
        issue1403_settle().await;
        assert_eq!(
            a.try_connection_generation(&peer_b),
            Ok(None),
            "generation 1 is closed"
        );
        assert!(
            issue1403_plane_entry(&a, &peer_b).is_none(),
            "the gatekeeper applied Closed for generation 1"
        );

        // The late PeerConnected for generation 1, then more than the grace
        // passes on any clock that it started.
        plane_note_connected(
            plane,
            &a.plane_peers,
            &a.plane_cleared_at,
            &a.node,
            &a.bandwidth,
            &a.upload_cap,
            peer_b.0,
            false,
        )
        .await;
        issue1403_backdate_clock(&a, &peer_b, PLANE_LEGACY_GRACE + Duration::from_secs(1));

        // Generation 2: a fresh connection, read at once.
        assert_eq!(a.connect_addr(b_addr).await.unwrap(), peer_b);
        let second = a
            .try_connection_generation(&peer_b)
            .unwrap()
            .expect("generation 2 is live");
        assert_ne!(first, second, "the redial is a new connection generation");
        assert_eq!(
            a.peer_admission(&peer_b).await,
            PeerAdmission::PlanePending,
            "generation 2 has had no hello and no {PLANE_LEGACY_GRACE:?} of its own"
        );

        a.try_shutdown().await.unwrap();
        b.try_shutdown().await.unwrap();
    }

    /// #1403 (RED on main): a gate read for a peer with no live connection
    /// starts no clock. Time while the peer is disconnected never counts
    /// toward the legacy grace.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn issue1403_gate_read_on_a_disconnected_peer_starts_no_clock() {
        let plane = "issue1403-disconnected-gate-read";
        let (_fabric, a, b, b_addr) = issue1403_legacy_pair(plane, 14031).await;
        let peer_b = b.peer_id();

        assert!(
            !a.plane_gate_allows(&peer_b),
            "a disconnected legacy peer is not plane-allowed"
        );
        assert!(
            issue1403_plane_entry(&a, &peer_b).is_none(),
            "a gate read on a disconnected peer inserts nothing"
        );

        // Even if a clock had started, the next connection must not use it.
        issue1403_backdate_clock(&a, &peer_b, PLANE_LEGACY_GRACE + Duration::from_secs(1));
        assert_eq!(a.connect_addr(b_addr).await.unwrap(), peer_b);
        assert_eq!(
            a.peer_admission(&peer_b).await,
            PeerAdmission::PlanePending,
            "time while disconnected does not count toward the legacy grace"
        );

        a.try_shutdown().await.unwrap();
        b.try_shutdown().await.unwrap();
    }

    /// #1403 guard (green before and after the fix): a legacy peer that
    /// stays on one connection generation for the grace is still admitted,
    /// and its next generation is gated again.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn issue1403_one_generation_still_gets_the_legacy_grace() {
        let plane = "issue1403-legacy-grace-kept";
        let (_fabric, a, b, b_addr) = issue1403_legacy_pair(plane, 14032).await;

        let peer_b = a.connect_addr(b_addr).await.unwrap();
        issue1403_settle().await;
        assert_eq!(
            a.peer_admission(&peer_b).await,
            PeerAdmission::PlanePending,
            "a new legacy connection waits for the grace"
        );
        issue1403_backdate_clock(&a, &peer_b, PLANE_LEGACY_GRACE + Duration::from_secs(1));
        assert_eq!(
            a.peer_admission(&peer_b).await,
            PeerAdmission::Admitted,
            "one generation that stayed the winner for the grace is admitted as legacy"
        );

        a.disconnect(&peer_b).await.unwrap();
        issue1403_settle().await;
        assert_eq!(a.connect_addr(b_addr).await.unwrap(), peer_b);
        assert_eq!(
            a.peer_admission(&peer_b).await,
            PeerAdmission::PlanePending,
            "the next generation of a legacy peer is gated again"
        );

        a.try_shutdown().await.unwrap();
        b.try_shutdown().await.unwrap();
    }

    /// #1403 R2 fixture: connect A to B on generation `A`, let the
    /// gatekeeper see it, and return the generation.
    async fn issue1403_connect_generation(a: &NetworkNode, b_addr: SocketAddr) -> (AntPeerId, u64) {
        let peer_b = a.connect_addr(b_addr).await.unwrap();
        issue1403_settle().await;
        let generation = a
            .try_connection_generation(&peer_b)
            .unwrap()
            .expect("generation A is live");
        (peer_b, generation)
    }

    /// #1403 R2: ant-quic supersedes generation A with B and then restores
    /// A with the same generation number (`WinnerUnavailableFallback`).
    /// Model it in the fabric and return when A reads as the winner again.
    /// `publish` says whether B's `Replaced` was queued before the restore.
    fn issue1403_supersede_then_restore(
        fabric: &sim::SimFabric,
        a: &NetworkNode,
        peer_b: &AntPeerId,
        generation: u64,
        publish: bool,
    ) {
        let (old, new) = fabric
            .supersede_link_for_test(&a.peer_id(), peer_b, publish)
            .expect("the pair has a link");
        assert_eq!(old, generation);
        assert_eq!(a.try_connection_generation(peer_b), Ok(Some(new)));
        assert!(fabric.restore_link_generation_for_test(&a.peer_id(), peer_b, generation));
        assert_eq!(
            a.try_connection_generation(peer_b),
            Ok(Some(generation)),
            "A is the winner again, with its old generation number"
        );
    }

    /// #1403 R2 (RED at 70dea07): A→B→restore A. A ran a clock for more
    /// than the grace before B superseded it. The restored A has only just
    /// become the winner again, so that clock must not count.
    ///
    /// The gate read runs before the gatekeeper task handles the queued
    /// lifecycle events: there is no await between the transitions and the
    /// synchronous read.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn issue1403_restored_generation_restarts_a_running_clock() {
        let plane = "issue1403-restore-running-clock";
        let (fabric, a, b, b_addr) = issue1403_legacy_pair(plane, 14033).await;
        let (peer_b, generation) = issue1403_connect_generation(&a, b_addr).await;
        assert!(
            matches!(
                issue1403_plane_entry(&a, &peer_b),
                Some(PlanePeerState::Pending { .. })
            ),
            "generation A has a running clock"
        );
        issue1403_backdate_clock(&a, &peer_b, PLANE_LEGACY_GRACE + Duration::from_secs(1));

        issue1403_supersede_then_restore(&fabric, &a, &peer_b, generation, true);
        assert!(
            !a.plane_gate_allows(&peer_b),
            "a restored generation starts a new grace: its earlier Live period does not count"
        );

        a.try_shutdown().await.unwrap();
        b.try_shutdown().await.unwrap();
    }

    /// #1403 R2 (RED at 70dea07): A→B→restore A after A was admitted as
    /// legacy. The legacy admission belongs to A's earlier Live period and
    /// must not survive the supersede. Same ordering as above: the gate
    /// read comes before the gatekeeper handles the events.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn issue1403_restored_generation_does_not_keep_a_legacy_admission() {
        let plane = "issue1403-restore-legacy-admission";
        let (fabric, a, b, b_addr) = issue1403_legacy_pair(plane, 14034).await;
        let (peer_b, generation) = issue1403_connect_generation(&a, b_addr).await;
        assert!(
            !a.plane_gate_allows(&peer_b),
            "a new legacy connection waits"
        );
        issue1403_backdate_clock(&a, &peer_b, PLANE_LEGACY_GRACE + Duration::from_secs(1));
        assert!(
            a.plane_gate_allows(&peer_b),
            "generation A served the whole grace: legacy admission"
        );

        issue1403_supersede_then_restore(&fabric, &a, &peer_b, generation, true);
        assert!(
            !a.plane_gate_allows(&peer_b),
            "a legacy admission does not survive supersede-then-restore"
        );

        a.try_shutdown().await.unwrap();
        b.try_shutdown().await.unwrap();
    }

    /// #1403 residual (Codex re-review of 8dacc99; David D281: partial fix
    /// now, finish in 0.49). Ignored until ant-quic#330 exposes the
    /// Live-period epoch: this case FAILS with the current fix.
    ///
    /// A→B→restore A, but B's outer registration has not published
    /// `Replaced` when the gate reads (ant-quic 0.27.61 does not bound that
    /// wait). The gate has no event to drain, so a clock from A's earlier
    /// Live period admits the restored A. To enable: bind the grace to the
    /// ant-quic Live-period epoch, then remove `#[ignore]`.
    #[ignore = "known #1403 residual; needs ant-quic#330 (Live-period accessor), D281"]
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn issue1403_unpublished_restore_restarts_a_running_clock() {
        let plane = "issue1403-unpublished-restore-clock";
        let (fabric, a, b, b_addr) = issue1403_legacy_pair(plane, 14035).await;
        let (peer_b, generation) = issue1403_connect_generation(&a, b_addr).await;
        issue1403_backdate_clock(&a, &peer_b, PLANE_LEGACY_GRACE + Duration::from_secs(1));

        issue1403_supersede_then_restore(&fabric, &a, &peer_b, generation, false);
        assert!(
            !a.plane_gate_allows(&peer_b),
            "a restored generation starts a new grace, also before ant-quic publishes the supersede"
        );

        a.try_shutdown().await.unwrap();
        b.try_shutdown().await.unwrap();
    }

    /// #1403 residual, `LegacyCleared` case. Ignored until ant-quic#330
    /// (D281); see `issue1403_unpublished_restore_restarts_a_running_clock`.
    #[ignore = "known #1403 residual; needs ant-quic#330 (Live-period accessor), D281"]
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn issue1403_unpublished_restore_does_not_keep_a_legacy_admission() {
        let plane = "issue1403-unpublished-restore-legacy";
        let (fabric, a, b, b_addr) = issue1403_legacy_pair(plane, 14036).await;
        let (peer_b, generation) = issue1403_connect_generation(&a, b_addr).await;
        assert!(!a.plane_gate_allows(&peer_b));
        issue1403_backdate_clock(&a, &peer_b, PLANE_LEGACY_GRACE + Duration::from_secs(1));
        assert!(a.plane_gate_allows(&peer_b), "legacy admission on A");

        issue1403_supersede_then_restore(&fabric, &a, &peer_b, generation, false);
        assert!(
            !a.plane_gate_allows(&peer_b),
            "a legacy admission does not survive an unpublished supersede-then-restore"
        );

        a.try_shutdown().await.unwrap();
        b.try_shutdown().await.unwrap();
    }

    /// #1403: the pure gate decision. A clock runs only for the generation
    /// it names, and no clock starts without a live generation.
    #[test]
    fn issue1403_plane_gate_step_counts_the_grace_per_generation() {
        let peer = test_ant_peer(7);
        let now = Instant::now();
        let old = now
            .checked_sub(PLANE_LEGACY_GRACE + Duration::from_secs(1))
            .expect("std Instant moves back 11 s");
        let never = || -> bool { panic!("the hello cache is not needed here") };
        let mut map = HashMap::new();

        // No live generation: not allowed, nothing inserted.
        assert!(!plane_gate_step(&mut map, peer, None, || false, false, now));
        assert!(map.is_empty());
        // ... unless the peer's hello matched within the TTL.
        assert!(plane_gate_step(&mut map, peer, None, || true, false, now));
        assert!(map.is_empty());

        // A first read on generation 1 starts its clock.
        assert!(!plane_gate_step(
            &mut map,
            peer,
            Some(1),
            || false,
            false,
            now
        ));
        assert_eq!(
            map.get(&peer),
            Some(&PlanePeerState::Pending {
                since: now,
                generation: 1
            })
        );

        // An old clock for generation 1 does not admit generation 2: the
        // clock restarts on generation 2.
        map.insert(
            peer,
            PlanePeerState::Pending {
                since: old,
                generation: 1,
            },
        );
        assert!(!plane_gate_step(
            &mut map,
            peer,
            Some(2),
            || false,
            false,
            now
        ));
        assert_eq!(
            map.get(&peer),
            Some(&PlanePeerState::Pending {
                since: now,
                generation: 2
            })
        );

        // The same generation for the whole grace is admitted as legacy.
        map.insert(
            peer,
            PlanePeerState::Pending {
                since: old,
                generation: 2,
            },
        );
        assert!(plane_gate_step(&mut map, peer, Some(2), never, false, now));
        assert_eq!(
            map.get(&peer),
            Some(&PlanePeerState::LegacyCleared { generation: 2 })
        );
        assert!(plane_gate_step(&mut map, peer, Some(2), never, false, now));

        // A legacy admission does not carry over to generation 3, and it
        // does not hold while the peer is disconnected.
        assert!(!plane_gate_step(&mut map, peer, None, || false, false, now));
        assert!(!plane_gate_step(
            &mut map,
            peer,
            Some(3),
            || false,
            false,
            now
        ));
        assert_eq!(
            map.get(&peer),
            Some(&PlanePeerState::Pending {
                since: now,
                generation: 3
            })
        );

        // A recent hello match clears a new generation at once, and a hello
        // match holds for the peer, with or without a live generation.
        assert!(plane_gate_step(
            &mut map,
            peer,
            Some(4),
            || true,
            false,
            now
        ));
        assert_eq!(map.get(&peer), Some(&PlanePeerState::Cleared));
        assert!(plane_gate_step(&mut map, peer, Some(5), never, false, now));
        assert!(plane_gate_step(&mut map, peer, None, never, false, now));
    }

    #[test]
    fn issue2528_plane_gate_step_refuses_legacy_cleared_when_hello_required() {
        let peer = test_ant_peer(9);
        let now = Instant::now();
        let old = now
            .checked_sub(PLANE_LEGACY_GRACE + Duration::from_secs(1))
            .expect("std Instant moves back 11 s");
        let never = || -> bool { panic!("the hello cache is not needed here") };
        let mut map = HashMap::new();

        map.insert(
            peer,
            PlanePeerState::Pending {
                since: old,
                generation: 1,
            },
        );
        assert!(!plane_gate_step(&mut map, peer, Some(1), never, true, now));
        assert_eq!(
            map.get(&peer),
            Some(&PlanePeerState::Pending {
                since: old,
                generation: 1
            })
        );

        map.insert(peer, PlanePeerState::LegacyCleared { generation: 1 });
        assert!(!plane_gate_step(&mut map, peer, Some(1), never, true, now));

        assert!(plane_gate_step(&mut map, peer, Some(2), || true, true, now));
        assert_eq!(map.get(&peer), Some(&PlanePeerState::Cleared));
        assert!(plane_gate_step(&mut map, peer, Some(2), never, true, now));
    }

    #[test]
    fn issue2528_allowlist_permits_only_listed_peers_when_non_empty() {
        let allowed = [0x11u8; 32];
        let denied = [0x22u8; 32];
        let empty = std::collections::HashSet::new();
        assert!(allowlist_permits_peer(&empty, &allowed));
        assert!(allowlist_permits_peer(&empty, &denied));

        let allowlist = std::collections::HashSet::from([allowed]);
        assert!(allowlist_permits_peer(&allowlist, &allowed));
        assert!(!allowlist_permits_peer(&allowlist, &denied));
    }

    #[test]
    fn issue2528_should_send_plane_hello_reply_rate_limits() {
        let replied_at = Arc::new(Mutex::new(HashMap::new()));
        let peer = test_ant_peer(11);
        assert!(should_send_plane_hello_reply(&replied_at, peer));
        assert!(!should_send_plane_hello_reply(&replied_at, peer));
    }

    #[test]
    fn issue2528_record_plane_cleared_prunes_by_reverify_ttl() {
        let cleared_at = Arc::new(Mutex::new(HashMap::new()));
        let now = Instant::now();
        let warm_peer = test_ant_peer(1);
        let warm_age = PLANE_HELLO_RETRY_INTERVAL + Duration::from_secs(30);
        let warm_at = now
            .checked_sub(warm_age)
            .expect("uptime must exceed warm age");
        let expired_peer = test_ant_peer(2);
        let expired_at = now.checked_sub(PLANE_REVERIFY_TTL + Duration::from_secs(1));

        {
            let mut map = cleared_at.lock().unwrap();
            map.insert(warm_peer, warm_at);
            if let Some(at) = expired_at {
                map.insert(expired_peer, at);
            }
            let start = map.len() as u64 + 1;
            for i in start..1025 {
                let mut id = [0u8; 32];
                id[..8].copy_from_slice(&i.to_le_bytes());
                map.insert(ant_quic::PeerId(id), now);
            }
            assert!(map.len() >= 1024);
        }

        let new_peer = test_ant_peer(255);
        record_plane_cleared(&cleared_at, new_peer);

        let map = cleared_at.lock().unwrap();
        assert!(
            map.contains_key(&warm_peer),
            "entry aged 2-600s must be retained by record_plane_cleared"
        );
        if expired_at.is_some() {
            assert!(
                !map.contains_key(&expired_peer),
                "entry older than PLANE_REVERIFY_TTL must be pruned"
            );
        }
        assert!(map.contains_key(&new_peer));
    }

    /// #1403 R2: the gate's drain of the lifecycle stream only removes
    /// entries. A winner change voids generation-bound state, and a lagged
    /// receiver voids all of it. A hello match stays.
    #[test]
    fn issue1403_drain_plane_lifecycle_voids_state_on_a_winner_change() {
        let now = Instant::now();
        let (p1, p2, p3) = (test_ant_peer(1), test_ant_peer(2), test_ant_peer(3));
        let (tx, rx) = broadcast::channel(4);
        let receiver = Mutex::new(Some(rx));
        let mut map = HashMap::from([
            (
                p1,
                PlanePeerState::Pending {
                    since: now,
                    generation: 5,
                },
            ),
            (p2, PlanePeerState::LegacyCleared { generation: 5 }),
            (p3, PlanePeerState::Cleared),
        ]);

        // A supersede (or a restore) of every peer.
        for peer in [p1, p2, p3] {
            tx.send((
                peer,
                ant_quic::PeerLifecycleEvent::Replaced {
                    old_generation: 5,
                    new_generation: 6,
                },
            ))
            .unwrap();
        }
        drain_plane_lifecycle(&receiver, &mut map);
        assert_eq!(map.len(), 1, "Replaced voids Pending and LegacyCleared");
        assert_eq!(map.get(&p3), Some(&PlanePeerState::Cleared));

        // A late Closed for the old generation keeps the live clock.
        let live = PlanePeerState::Pending {
            since: now,
            generation: 6,
        };
        map.insert(p1, live);
        tx.send((
            p1,
            ant_quic::PeerLifecycleEvent::Closed {
                generation: 5,
                reason: ant_quic::ConnectionCloseReason::Superseded,
            },
        ))
        .unwrap();
        drain_plane_lifecycle(&receiver, &mut map);
        assert_eq!(map.get(&p1), Some(&live));

        // A lag lost events: every generation-bound entry goes.
        map.insert(p2, PlanePeerState::LegacyCleared { generation: 6 });
        for _ in 0..6 {
            tx.send((
                p3,
                ant_quic::PeerLifecycleEvent::Established { generation: 7 },
            ))
            .unwrap();
        }
        drain_plane_lifecycle(&receiver, &mut map);
        assert_eq!(map.len(), 1, "a lagged drain keeps only hello matches");
        assert_eq!(map.get(&p3), Some(&PlanePeerState::Cleared));

        // The stream ends with the node.
        drop(tx);
        drain_plane_lifecycle(&receiver, &mut map);
        assert!(receiver.lock().unwrap().is_none());
    }

    /// #1403: a lifecycle `Closed` removes a generation-bound entry only for
    /// its own generation.
    #[test]
    fn issue1403_plane_note_closed_keeps_the_live_generation() {
        let peer = test_ant_peer(8);
        let now = Instant::now();
        let map = Mutex::new(HashMap::new());
        let set = |state: PlanePeerState| {
            map.lock().unwrap().insert(peer, state);
        };
        let get = || map.lock().unwrap().get(&peer).copied();

        let pending = PlanePeerState::Pending {
            since: now,
            generation: 2,
        };
        set(pending);
        plane_note_closed(&map, peer, Some(1));
        assert_eq!(get(), Some(pending), "a late Closed(1) keeps generation 2");
        plane_note_closed(&map, peer, Some(2));
        assert_eq!(get(), None, "Closed(2) removes generation 2");

        set(PlanePeerState::LegacyCleared { generation: 2 });
        plane_note_closed(&map, peer, Some(1));
        assert_eq!(get(), Some(PlanePeerState::LegacyCleared { generation: 2 }));
        plane_note_closed(&map, peer, Some(2));
        assert_eq!(get(), None);

        set(pending);
        plane_note_closed(&map, peer, None);
        assert_eq!(get(), None, "PeerDisconnected has no generation");

        set(PlanePeerState::Cleared);
        plane_note_closed(&map, peer, Some(1));
        assert_eq!(get(), None, "any close removes a hello match");
    }

    /// Boundary regression for ant-quic's transport-aware connected snapshot.
    ///
    /// The dependency's `constrained_peer_connectivity_surfaces_match_send_routing`
    /// test owns the actual constrained handshake/send proof. Once that
    /// predicate returns a BLE peer, x0x must retain it as send-ready so
    /// `gossip_plane_peers` continues to feed both PlumTree and keepalives.
    #[test]
    fn constrained_transport_ready_peer_is_retained_for_gossip() {
        let constrained = test_ant_peer(2);
        let connection = ant_quic::PeerConnection {
            peer_id: constrained,
            remote_addr: ant_quic::TransportAddr::Ble {
                device_id: [0x20; 6],
                service_uuid: None,
            },
            traversal_method: ant_quic::TraversalMethod::Direct,
            side: ant_quic::Side::Client,
            authenticated: false,
            connected_at: Instant::now(),
            last_activity: Instant::now(),
        };

        assert_eq!(send_ready_peer_ids([connection]), vec![constrained]);
    }

    /// Issue #292 invariant D: a PolicyRejection tombstone present at the
    /// inbound admit seam must not surface `PeerConnected`. This is the
    /// atomic check+emit helper the accept loop uses after cache awaits —
    /// the window that leaked admission when `accept()` had already
    /// yielded before the tombstone landed.
    #[test]
    fn inbound_admit_emits_no_peer_connected_when_policy_rejection_tombstone_is_live() {
        let map = Mutex::new(HashMap::from([(
            [1u8; 32],
            ReconnectSuppression {
                reason: DisconnectReason::PolicyRejection,
                set_at: Instant::now(),
            },
        )]));
        let (tx, mut rx) = broadcast::channel(16);
        let pool = ConnectionPool::new(
            8,
            Duration::from_secs(300),
            CONNECTION_POOL_EVICTION_INTERVAL,
        );
        let addr = "127.0.0.1:1".parse().unwrap();

        assert!(
            try_admit_inbound_peer(&map, &tx, &pool, [1u8; 32], addr).is_none(),
            "a live PolicyRejection tombstone must refuse inbound admit"
        );
        assert!(
            rx.try_recv().is_err(),
            "refusing inbound admit must not emit PeerConnected"
        );
        assert_eq!(
            pool.snapshot().active_count,
            0,
            "refusing inbound admit must not record pool activity"
        );
        assert!(
            reconnect_suppression_is_live(&map, [1u8; 32]),
            "the refuse path must not clear or refresh the tombstone"
        );
    }

    /// Companion to the refuse test: an unsuppressed inbound peer still
    /// admits. Guards against the helper becoming a permanent no-op.
    #[test]
    fn inbound_admit_emits_peer_connected_when_peer_is_unsuppressed() {
        let map = Mutex::new(HashMap::new());
        let (tx, mut rx) = broadcast::channel(16);
        let pool = ConnectionPool::new(
            8,
            Duration::from_secs(300),
            CONNECTION_POOL_EVICTION_INTERVAL,
        );
        let addr = "127.0.0.1:2".parse().unwrap();

        let evicted = try_admit_inbound_peer(&map, &tx, &pool, [2u8; 32], addr)
            .expect("an unsuppressed inbound peer must admit");
        assert!(
            evicted.is_empty(),
            "a single admit under cap must not LRU-evict"
        );
        match rx.try_recv() {
            Ok(NetworkEvent::PeerConnected { peer_id, address }) => {
                assert_eq!(peer_id, [2u8; 32], "emitted peer id");
                assert_eq!(address, addr, "emitted address");
            }
            other => panic!("expected PeerConnected, got {other:?}"),
        }
        assert_eq!(
            pool.snapshot().active_count,
            1,
            "an admitted inbound peer must enter the connection pool"
        );
    }

    #[test]
    fn a_test_build_keeps_the_default_config_off_the_live_mesh() {
        assert!(test_isolation_active());
        let config = NetworkConfig::default();
        assert_eq!(config.known_peers(true).count(), 0);
        assert_eq!(
            config.known_peers(false).count(),
            config.bootstrap_nodes.len()
        );
        assert!(!config.mdns_allowed(true));
        assert!(config.mdns_allowed(false));

        let on_plane = |id: &str| NetworkConfig {
            network_id: Some(id.to_string()),
            bootstrap_nodes: vec!["127.0.0.1:5483".parse().unwrap()],
            ..NetworkConfig::default()
        };
        assert!(!on_plane(crate::server::PROD_PLANE_ID).mdns_allowed(true));
        assert!(on_plane("x0x.test").mdns_allowed(true));
        assert_eq!(on_plane("x0x.test").known_peers(true).count(), 1);

        let seed: SocketAddr = DEFAULT_BOOTSTRAP_PEERS[0].parse().unwrap();
        let loopback: SocketAddr = "127.0.0.1:1".parse().unwrap();
        assert_eq!(
            without_isolated_addrs(vec![seed, loopback], true),
            [loopback]
        );
    }

    #[tokio::test]
    async fn a_test_build_refuses_to_dial_a_seed() {
        let node = NetworkNode::new(test_network_config(), None, None)
            .await
            .unwrap();
        for seed in DEFAULT_BOOTSTRAP_PEERS {
            let error = node
                .connect_addr(seed.parse().unwrap())
                .await
                .expect_err("the dial must be refused");
            assert!(error.to_string().contains("test isolation"), "{error}");
        }
    }

    #[tokio::test]
    async fn test_gossip_transport_trait() {
        let config = test_network_config();
        let node = NetworkNode::new(config, None, None).await.unwrap();

        // Test local_peer_id() method
        let peer_id = node.local_peer_id();
        assert_eq!(peer_id.to_bytes().len(), 32);

        // Test close() method
        assert!(node.close().await.is_ok());
    }

    #[test]
    fn test_peer_id_conversion() {
        // Create a test peer ID
        let bytes = [42u8; 32];
        let ant_peer = ant_quic::PeerId(bytes);
        let gossip_peer = ant_to_gossip_peer_id(&ant_peer);

        // Convert back
        let ant_peer_2 = gossip_to_ant_peer_id(&gossip_peer);

        // Should be identical
        assert_eq!(ant_peer, ant_peer_2);
        assert_eq!(gossip_peer.to_bytes(), bytes);
    }

    #[test]
    fn test_network_config_defaults() {
        let config = NetworkConfig::default();

        assert!(config.bind_addr.is_none());

        // Verify default bootstrap nodes are included. ADR-0011: each of the 4
        // VPS is seeded on both UDP/443 and UDP/5483, in IPv4 and IPv6 →
        // 4 nodes × 2 ports × 2 families = 16 entries when IPv6 is available
        // (#2094 removed the two closed Hetzner hosts).
        assert_eq!(
            config.bootstrap_nodes.len(),
            16,
            "Should have 16 default bootstrap nodes (4 nodes × {{443,5483}} × {{IPv4,IPv6}})"
        );

        // Verify specific bootstrap addresses
        let expected_addrs: Vec<SocketAddr> = DEFAULT_BOOTSTRAP_PEERS
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();

        for expected in &expected_addrs {
            assert!(
                config.bootstrap_nodes.contains(expected),
                "Bootstrap nodes should include {}",
                expected
            );
        }

        assert_eq!(config.max_connections, DEFAULT_MAX_CONNECTIONS);
        assert_eq!(config.connection_timeout, DEFAULT_CONNECTION_TIMEOUT);
    }

    #[test]
    fn peer_relay_to_policy_clamps_zero_threshold_to_one() {
        // Why: a TOML config with `fail_threshold = 0` would otherwise mean
        // `entry.recent_failures.len() >= 0` - always true - silently flipping
        // the engine into "every direct-DM failure triggers a relay" the
        // moment the operator opts in. Clamping to `>= 1` is the only thing
        // standing between a typo and a wholesale relay fan-out.
        let cfg = PeerRelayConfig {
            enabled: true,
            require_contact_to_relay: false,
            fail_threshold: 0,
            fail_window_ms: 60_000,
            candidates: Vec::new(),
            ..Default::default()
        };
        let policy = cfg.to_policy();
        assert_eq!(
            policy.fail_threshold, 1,
            "fail_threshold = 0 must clamp to 1"
        );
        assert!(policy.enabled);
        assert!(
            !policy.require_contact_to_relay,
            "require_contact_to_relay must carry through to_policy"
        );
        assert_eq!(policy.fail_window, Duration::from_millis(60_000));
    }

    #[test]
    fn peer_relay_to_policy_preserves_non_zero_threshold() {
        // Why: the clamp must be a floor, not a rewrite - a legitimate
        // operator-set threshold (e.g. 5) survives unchanged.
        let cfg = PeerRelayConfig {
            enabled: true,
            require_contact_to_relay: false,
            fail_threshold: 5,
            fail_window_ms: 120_000,
            candidates: Vec::new(),
            ..Default::default()
        };
        let policy = cfg.to_policy();
        assert_eq!(policy.fail_threshold, 5);
        assert_eq!(policy.fail_window, Duration::from_millis(120_000));
    }

    #[test]
    fn peer_relay_to_policy_clamps_zero_limit_window_to_one_ms() {
        // Why (#193): a TOML config with `limit_window_ms = 0` would make
        // every committed charge prune on the next admission, silently
        // disabling the per-sender/global/byte caps — turning an opted-in
        // relay into an unbounded one via a typo. Clamping to
        // MIN_RELAY_LIMIT_WINDOW (1 ms) keeps accounting live; the positive
        // 1 ms floor survives unchanged.
        let clamped = PeerRelayConfig {
            enabled: true,
            limit_window_ms: 0,
            ..Default::default()
        };
        assert_eq!(
            clamped.to_policy().limit_window,
            crate::peer_relay::MIN_RELAY_LIMIT_WINDOW,
            "limit_window_ms = 0 must clamp to MIN_RELAY_LIMIT_WINDOW"
        );

        let one_ms = PeerRelayConfig {
            enabled: true,
            limit_window_ms: 1,
            ..Default::default()
        };
        assert_eq!(
            one_ms.to_policy().limit_window,
            crate::peer_relay::MIN_RELAY_LIMIT_WINDOW,
            "1 ms is the floor and survives unchanged"
        );

        // A generous window is carried through, not clamped.
        let generous = PeerRelayConfig {
            enabled: true,
            limit_window_ms: 120_000,
            ..Default::default()
        };
        assert_eq!(
            generous.to_policy().limit_window,
            Duration::from_millis(120_000)
        );
    }

    #[test]
    fn pool_evicts_after_idle_threshold() {
        let pool =
            ConnectionPool::new(8, Duration::from_secs(5), CONNECTION_POOL_EVICTION_INTERVAL);
        let now = Instant::now();
        let old = now.checked_sub(Duration::from_secs(10)).unwrap_or(now);
        let fresh = now.checked_sub(Duration::from_secs(1)).unwrap_or(now);
        let stale_peer = test_ant_peer(1);
        let fresh_peer = test_ant_peer(2);

        assert!(pool
            .sync_connected_peers(vec![(stale_peer, old), (fresh_peer, fresh)])
            .is_empty());

        let evicted = pool.evict_idle(now);
        assert_eq!(evicted, vec![stale_peer]);

        let snapshot = pool.snapshot();
        assert_eq!(snapshot.active_count, 1);
        assert_eq!(snapshot.idle_evictions_total, 1);
    }

    #[test]
    fn pool_caps_active_connections_at_max() {
        let pool = ConnectionPool::new(
            2,
            Duration::from_secs(60),
            CONNECTION_POOL_EVICTION_INTERVAL,
        );
        let now = Instant::now();
        let p1 = test_ant_peer(1);
        let p2 = test_ant_peer(2);
        let p3 = test_ant_peer(3);

        let evicted = pool.sync_connected_peers(vec![
            (p1, now.checked_sub(Duration::from_secs(3)).unwrap_or(now)),
            (p2, now.checked_sub(Duration::from_secs(2)).unwrap_or(now)),
            (p3, now.checked_sub(Duration::from_secs(1)).unwrap_or(now)),
        ]);

        assert_eq!(evicted, vec![p1]);
        let snapshot = pool.snapshot();
        assert_eq!(snapshot.active_count, 2);
        assert_eq!(snapshot.max_connections, 2);
        assert_eq!(snapshot.lru_evictions_total, 1);
    }

    #[test]
    fn pool_lru_eviction_respects_recent_activity() {
        let pool = ConnectionPool::new(
            2,
            Duration::from_secs(60),
            CONNECTION_POOL_EVICTION_INTERVAL,
        );
        let now = Instant::now();
        let p1 = test_ant_peer(1);
        let p2 = test_ant_peer(2);
        let p3 = test_ant_peer(3);

        assert!(pool
            .sync_connected_peers(vec![
                (p1, now.checked_sub(Duration::from_secs(10)).unwrap_or(now)),
                (p2, now.checked_sub(Duration::from_secs(9)).unwrap_or(now)),
            ])
            .is_empty());
        assert!(pool.note_activity(p1).is_empty());

        let evicted = pool.note_activity(p3);
        assert_eq!(evicted, vec![p2]);

        let snapshot = pool.snapshot();
        assert_eq!(snapshot.active_count, 2);
        assert_eq!(snapshot.lru_evictions_total, 1);
    }

    #[test]
    fn pool_stall_credit_prevents_false_eviction_after_pause_and_evicts_after_observed_silence() {
        let pool = ConnectionPool::new(
            8,
            CONNECTION_POOL_IDLE_EVICT_AFTER,
            CONNECTION_POOL_EVICTION_INTERVAL,
        );
        let t0 = Instant::now();
        let p1 = test_ant_peer(1);
        let p2 = test_ant_peer(2);

        assert!(pool.sync_connected_peers(vec![(p1, t0)]).is_empty());
        assert!(pool.evict_idle(t0).is_empty());

        // Peers were active just before a 420 s process pause.
        assert!(pool
            .sync_connected_peers(vec![
                (p1, t0 + Duration::from_secs(60)),
                (p2, t0 + Duration::from_secs(55)),
            ])
            .is_empty());

        // First sweep after resume credits 420 - 60 = 360 s: neither peer is evicted.
        let t_resume = t0 + Duration::from_secs(420);
        assert!(pool.evict_idle(t_resume).is_empty());
        let snap = pool.snapshot();
        assert_eq!(snap.active_count, 2);
        assert_eq!(snap.idle_evictions_total, 0);

        for secs in [60, 120, 180, 240, 294] {
            assert!(pool
                .evict_idle(t_resume + Duration::from_secs(secs))
                .is_empty());
        }

        // p2 had 5 s of pre-pause silence and hits 300 s observed silence at +295 s.
        assert_eq!(
            pool.evict_idle(t_resume + Duration::from_secs(295)),
            vec![p2]
        );
        assert!(pool
            .evict_idle(t_resume + Duration::from_secs(299))
            .is_empty());

        // p1 had 0 s of pre-pause silence and hits 300 s observed silence at +300 s.
        assert_eq!(
            pool.evict_idle(t_resume + Duration::from_secs(300)),
            vec![p1]
        );
        let snap = pool.snapshot();
        assert_eq!(snap.active_count, 0);
        assert_eq!(snap.idle_evictions_total, 2);
    }

    #[test]
    fn pool_stall_credit_preserves_pre_pause_idleness_without_over_credit() {
        let pool = ConnectionPool::new(
            8,
            CONNECTION_POOL_IDLE_EVICT_AFTER,
            CONNECTION_POOL_EVICTION_INTERVAL,
        );
        let t0 = Instant::now();
        let peer = test_ant_peer(1);

        assert!(pool.sync_connected_peers(vec![(peer, t0)]).is_empty());
        for secs in [10, 70, 130, 190] {
            assert!(pool.evict_idle(t0 + Duration::from_secs(secs)).is_empty());
        }

        // Next sweep was due at t0 + 250 s; a 420 s pause delays it to t0 + 670 s.
        // Observed idle time is 250 s, which must be preserved without over-crediting.
        let t_resume = t0 + Duration::from_secs(670);
        assert!(pool.evict_idle(t_resume).is_empty());
        assert_eq!(pool.snapshot().idle_evictions_total, 0);

        assert!(pool
            .evict_idle(t_resume + Duration::from_secs(49))
            .is_empty());
        assert_eq!(
            pool.evict_idle(t_resume + Duration::from_secs(60)),
            vec![peer]
        );
        let snap = pool.snapshot();
        assert_eq!(snap.active_count, 0);
        assert_eq!(snap.idle_evictions_total, 1);
    }

    #[test]
    fn pool_stall_credit_handles_missed_tick_burst_without_eviction() {
        let pool = ConnectionPool::new(
            8,
            CONNECTION_POOL_IDLE_EVICT_AFTER,
            CONNECTION_POOL_EVICTION_INTERVAL,
        );
        let t0 = Instant::now();
        let peer = test_ant_peer(1);

        assert!(pool.sync_connected_peers(vec![(peer, t0)]).is_empty());
        assert!(pool.evict_idle(t0).is_empty());

        let pre_pause = t0 + Duration::from_secs(50);
        assert!(pool
            .sync_connected_peers(vec![(peer, pre_pause)])
            .is_empty());

        // Several back-to-back burst ticks at the same resume Instant must not evict
        // or over-credit beyond the actual pause duration.
        let t_resume = t0 + Duration::from_secs(420);
        for _ in 0..7 {
            assert!(pool
                .sync_connected_peers(vec![(peer, pre_pause)])
                .is_empty());
            assert!(pool.evict_idle(t_resume).is_empty());
        }
        let snap = pool.snapshot();
        assert_eq!(snap.active_count, 1);
        assert_eq!(snap.idle_evictions_total, 0);

        for secs in [60, 120, 180, 240, 289] {
            assert!(pool
                .evict_idle(t_resume + Duration::from_secs(secs))
                .is_empty());
        }
        assert_eq!(
            pool.evict_idle(t_resume + Duration::from_secs(290)),
            vec![peer]
        );
    }

    #[tokio::test]
    async fn node_pool_sweep_after_simulated_pause_keeps_peer_and_avoids_suppression() {
        let node_a = NetworkNode::new(test_network_config(), None, None)
            .await
            .unwrap();
        let node_b = NetworkNode::new(test_network_config(), None, None)
            .await
            .unwrap();

        let b_addr: SocketAddr = format!("127.0.0.1:{}", node_b.bound_addr().await.unwrap().port())
            .parse()
            .unwrap();
        let b_id = node_b.peer_id();

        let (_, connected_id) = node_a
            .connect_peer_with_addrs(b_id, vec![b_addr])
            .await
            .expect("loopback connect must succeed");
        assert_eq!(connected_id, b_id);

        let t0 = Instant::now();
        node_a.run_connection_pool_eviction_sweep_at(t0).await;
        let baseline = node_a.connection_pool_diagnostics();
        assert_eq!(baseline.active_count, 1);
        assert_eq!(baseline.idle_evictions_total, 0);
        assert!(!node_a.is_reconnect_suppressed(b_id.0));

        let t_after_pause = t0 + Duration::from_secs(420);
        node_a
            .run_connection_pool_eviction_sweep_at(t_after_pause)
            .await;
        node_a
            .run_connection_pool_eviction_sweep_at(t_after_pause)
            .await;

        let after = node_a.connection_pool_diagnostics();
        assert_eq!(after.idle_evictions_total, 0);
        assert_eq!(after.active_count, 1);
        assert!(!node_a.is_reconnect_suppressed(b_id.0));
        assert!(node_a.connected_peers().await.contains(&b_id));

        node_a.shutdown().await;
        node_b.shutdown().await;
    }

    #[test]
    fn pre_send_probe_not_needed_for_fresh_ready_connection() {
        let health = ant_quic::ConnectionHealth {
            connected: true,
            reader_task_active: Some(true),
            ..Default::default()
        };

        assert!(!NetworkNode::peer_needs_pre_send_probe(
            &health,
            Duration::from_secs(1),
            None
        ));
    }

    #[test]
    fn pre_send_probe_needed_for_idle_ready_connection() {
        let health = ant_quic::ConnectionHealth {
            connected: true,
            reader_task_active: Some(true),
            ..Default::default()
        };

        assert!(NetworkNode::peer_needs_pre_send_probe(
            &health,
            PRE_SEND_LIVENESS_IDLE_THRESHOLD,
            None
        ));
    }

    #[test]
    fn pre_send_probe_not_needed_during_liveness_cooldown() {
        let health = ant_quic::ConnectionHealth {
            connected: true,
            reader_task_active: Some(true),
            ..Default::default()
        };

        assert!(!NetworkNode::peer_needs_pre_send_probe(
            &health,
            PRE_SEND_LIVENESS_IDLE_THRESHOLD.saturating_mul(10),
            Some(Duration::from_secs(5))
        ));
    }

    #[test]
    fn pre_send_probe_needed_after_liveness_cooldown_expires() {
        let health = ant_quic::ConnectionHealth {
            connected: true,
            reader_task_active: Some(true),
            ..Default::default()
        };

        assert!(NetworkNode::peer_needs_pre_send_probe(
            &health,
            PRE_SEND_LIVENESS_IDLE_THRESHOLD,
            Some(PRE_SEND_LIVENESS_COOLDOWN)
        ));
    }

    #[test]
    fn pre_send_probe_needed_for_inactive_reader() {
        let health = ant_quic::ConnectionHealth {
            connected: true,
            reader_task_active: Some(false),
            ..Default::default()
        };

        assert!(NetworkNode::peer_needs_pre_send_probe(
            &health,
            Duration::from_secs(1),
            Some(Duration::from_secs(5))
        ));
    }

    #[test]
    fn pre_send_probe_needed_for_disconnected_peer_during_cooldown() {
        let health = ant_quic::ConnectionHealth {
            connected: false,
            reader_task_active: Some(true),
            ..Default::default()
        };

        assert!(NetworkNode::peer_needs_pre_send_probe(
            &health,
            Duration::from_secs(1),
            Some(Duration::from_secs(5))
        ));
    }

    #[test]
    fn one_sided_link_is_one_direction_stale_on_the_same_peer() {
        let quiet = LinkTrafficAge {
            sent_ago: Some(Duration::from_secs(90)),
            received_ago: Some(Duration::from_secs(90)),
        };
        let fresh = LinkTrafficAge {
            sent_ago: Some(Duration::from_secs(1)),
            received_ago: Some(Duration::from_secs(1)),
        };
        let missing = LinkTrafficAge {
            sent_ago: None,
            received_ago: None,
        };
        let send_stale = LinkTrafficAge {
            sent_ago: Some(Duration::from_secs(90)),
            received_ago: Some(Duration::from_secs(1)),
        };
        let recv_stale = LinkTrafficAge {
            sent_ago: Some(Duration::from_secs(1)),
            received_ago: Some(Duration::from_secs(90)),
        };
        let not_fresh_enough = LinkTrafficAge {
            sent_ago: Some(Duration::from_secs(90)),
            received_ago: Some(Duration::from_secs(30)),
        };
        assert!(
            one_sided_link_indexes(&[quiet]).is_empty(),
            "both directions idle is a quiet peer"
        );
        assert!(
            one_sided_link_indexes(&[quiet, fresh]).is_empty(),
            "fresh traffic on another peer does not flag a quiet peer"
        );
        assert!(one_sided_link_indexes(&[missing, fresh]).is_empty());
        assert!(one_sided_link_indexes(&[not_fresh_enough]).is_empty());
        assert_eq!(one_sided_link_indexes(&[send_stale]), vec![0]);
        assert_eq!(one_sided_link_indexes(&[recv_stale]), vec![0]);
    }

    /// #1419: a both-directions-stale peer is a probe candidate only while
    /// another sampled peer has fresh traffic. The eph `r0481pre-e2e`
    /// observation (610 s sent / 725 s received against sub-2 s peers) is
    /// this shape; ages alone do not make it one-sided.
    #[test]
    fn both_stale_link_is_a_probe_candidate_only_while_other_peers_flow() {
        let observed = LinkTrafficAge {
            sent_ago: Some(Duration::from_secs(610)),
            received_ago: Some(Duration::from_secs(725)),
        };
        let fresh = LinkTrafficAge {
            sent_ago: Some(Duration::from_secs(1)),
            received_ago: Some(Duration::from_secs(1)),
        };
        let one_sided = LinkTrafficAge {
            sent_ago: Some(Duration::from_secs(90)),
            received_ago: Some(Duration::from_secs(1)),
        };
        let missing = LinkTrafficAge {
            sent_ago: None,
            received_ago: Some(Duration::from_secs(610)),
        };
        let sample = |byte: u8, age: LinkTrafficAge| LinkAgeSample {
            peer: test_ant_peer(byte),
            age,
        };
        let stale_peer = sample(1, observed);
        let fresh_peer = sample(2, fresh);
        let nobody = std::collections::HashSet::new();
        assert_eq!(
            both_stale_candidate_indexes(&[stale_peer, fresh_peer], &nobody),
            vec![0],
            "the observed both-stale shape next to a flowing peer is a probe candidate"
        );
        assert!(
            both_stale_candidate_indexes(&[stale_peer], &nobody).is_empty(),
            "a node whose every peer is quiet selects nobody"
        );
        assert!(
            both_stale_candidate_indexes(&[stale_peer, sample(3, observed)], &nobody).is_empty(),
            "two quiet peers without flowing traffic select nobody"
        );
        assert!(
            both_stale_candidate_indexes(&[sample(1, one_sided), fresh_peer], &nobody).is_empty(),
            "a fresh direction on the same peer is the immediate rule, not a probe candidate"
        );
        assert!(
            both_stale_candidate_indexes(&[sample(1, missing), fresh_peer], &nobody).is_empty(),
            "a missing timestamp is neither stale nor fresh"
        );
        // The flowing peer was probed successfully inside the last 10 s:
        // its freshness is this node's own probe, not traffic, so it does
        // not qualify another quiet peer.
        let probe_fresh: std::collections::HashSet<AntPeerId> =
            [fresh_peer.peer].into_iter().collect();
        assert!(
            both_stale_candidate_indexes(&[stale_peer, fresh_peer], &probe_fresh).is_empty(),
            "a peer this node probed does not qualify another quiet peer"
        );
    }

    /// #1419: one tick's probe order puts never-probed peers first, then
    /// the longest since their last probe, and keeps sample order between
    /// equals. The per-tick cap then cannot starve the tail.
    #[test]
    fn both_stale_probe_order_prefers_never_probed_then_oldest() {
        let now = Instant::now();
        let peers: Vec<AntPeerId> = (1..=4).map(test_ant_peer).collect();
        let mut probe_ats = HashMap::new();
        probe_ats.insert(peers[0], now - Duration::from_secs(50));
        probe_ats.insert(peers[1], now - Duration::from_secs(10));
        let mut to_probe = vec![peers[0], peers[1], peers[2], peers[3]];
        order_one_sided_probes(&mut to_probe, &probe_ats);
        assert_eq!(
            to_probe,
            vec![peers[2], peers[3], peers[0], peers[1]],
            "never-probed first, then oldest-probed, sample order between equals"
        );
    }

    /// #1419: only a probe failure that names the link confirms a
    /// both-directions-stale peer. A busy endpoint, a probe-incapable
    /// peer, a peer that left the table and a generic send error are
    /// inconclusive, so a healthy quiet link is never degraded by them.
    #[test]
    fn both_stale_probe_failure_is_classified_by_cause() {
        use ant_quic::EndpointError;
        let confirms = |error: ant_quic::NodeError| one_sided_probe_confirms_broken(&error);
        let pre_send_inconclusive =
            |error: ant_quic::NodeError| pre_send_probe_error_is_inconclusive(&error);
        assert!(
            pre_send_inconclusive(ant_quic::NodeError::Endpoint(
                EndpointError::ProbeOverBudget
            )),
            "a busy endpoint must not refresh the connection"
        );
        assert!(
            !pre_send_inconclusive(ant_quic::NodeError::Endpoint(EndpointError::ProbeTimeout)),
            "a timeout still refreshes"
        );
        assert!(
            !pre_send_inconclusive(ant_quic::NodeError::Endpoint(
                EndpointError::ConnectionClosed {
                    reason: ant_quic::ConnectionCloseReason::Superseded
                }
            )),
            "a closed connection still refreshes"
        );
        assert!(confirms(ant_quic::NodeError::Endpoint(
            EndpointError::ProbeTimeout
        )));
        assert!(confirms(ant_quic::NodeError::Endpoint(
            EndpointError::ConnectionClosed {
                reason: ant_quic::ConnectionCloseReason::LifecycleCleanup
            }
        )));
        assert!(
            confirms(ant_quic::NodeError::Endpoint(
                EndpointError::ConnectionClosed {
                    reason: ant_quic::ConnectionCloseReason::Superseded
                }
            )),
            "the sim's moved-winner refusal names the link"
        );
        assert!(
            !confirms(ant_quic::NodeError::Endpoint(EndpointError::Connection(
                "failed to reserve unique probe tag".to_string()
            ))),
            "a generic send error can be a local failure"
        );
        assert!(
            !confirms(ant_quic::NodeError::Endpoint(
                EndpointError::ConnectionClosed {
                    reason: ant_quic::ConnectionCloseReason::PeerShutdown
                }
            )),
            "a clean close by the peer does not confirm"
        );
        assert!(
            !confirms(ant_quic::NodeError::Endpoint(
                EndpointError::ConnectionClosed {
                    reason: ant_quic::ConnectionCloseReason::ApplicationClosed
                }
            )),
            "an application close does not confirm"
        );
        assert!(
            !confirms(ant_quic::NodeError::Connection(
                "a generic connection error".to_string()
            )),
            "a generic connection error does not name the link"
        );
        assert!(
            !confirms(ant_quic::NodeError::Endpoint(
                EndpointError::ProbeOverBudget
            )),
            "a busy endpoint is inconclusive"
        );
        assert!(
            !confirms(ant_quic::NodeError::Endpoint(EndpointError::NotSupported)),
            "a probe-incapable peer is inconclusive"
        );
        assert!(
            !confirms(ant_quic::NodeError::Endpoint(EndpointError::PeerNotFound(
                test_ant_peer(9)
            ))),
            "a peer that left the table is inconclusive"
        );
        assert!(!confirms(ant_quic::NodeError::ShuttingDown));
    }

    /// #1419: an inconclusive probe extends no confirmation. The sticky
    /// flag survives, but the confirmation keeps its own timestamp, so
    /// once it leaves the window the peer is neither degraded nor
    /// re-dialled on the inconclusive evidence alone.
    #[test]
    fn both_stale_inconclusive_probe_extends_no_confirmation() {
        use ant_quic::EndpointError;
        let t0 = Instant::now();
        let stale = LinkTrafficAge {
            sent_ago: Some(Duration::from_secs(90)),
            received_ago: Some(Duration::from_secs(90)),
        };
        let peer = test_ant_peer(1);
        let samples = [LinkAgeSample { peer, age: stale }];
        let mut map = std::collections::HashMap::new();

        apply_one_sided_probe(
            map.entry(peer).or_default(),
            t0,
            &Err(ant_quic::NodeError::Endpoint(EndpointError::ProbeTimeout)),
        );
        assert_eq!(
            plan_one_sided_repairs(&mut map, &samples, t0),
            vec![peer],
            "a confirming probe inside the window re-dials"
        );

        let t1 = t0 + Duration::from_secs(50);
        apply_one_sided_probe(
            map.get_mut(&peer).expect("entry"),
            t1,
            &Err(ant_quic::NodeError::Endpoint(
                EndpointError::ProbeOverBudget,
            )),
        );
        assert!(
            map[&peer].both_stale_confirmed,
            "the sticky flag survives a busy endpoint"
        );
        assert_eq!(
            map[&peer].both_stale_confirmed_at,
            Some(t0),
            "an inconclusive probe extends no confirmation"
        );

        let t2 = t0 + Duration::from_secs(70);
        assert!(
            plan_one_sided_repairs(&mut map, &samples, t2).is_empty(),
            "inconclusive evidence alone does not re-dial"
        );
        assert!(
            map.contains_key(&peer),
            "the probe cooldown keeps the entry"
        );

        apply_one_sided_probe(map.get_mut(&peer).expect("entry"), t2, &Ok(Duration::ZERO));
        assert!(!map[&peer].both_stale_confirmed, "a success clears");
        assert_eq!(map[&peer].both_stale_confirmed_at, None);
    }

    /// #1419: the probe envelope's own send is not peer traffic. While
    /// the probe cooldown is live, the send-fresh/receive-stale shape the
    /// probe itself creates must not reach the immediate rule, or an
    /// inconclusive probe would degrade and re-dial through the back
    /// door. The reverse shape, a real inbound direction, still applies.
    #[test]
    fn both_stale_probe_send_is_not_peer_traffic() {
        let probe_made = LinkTrafficAge {
            sent_ago: Some(Duration::from_secs(1)),
            received_ago: Some(Duration::from_secs(90)),
        };
        let real_inbound = LinkTrafficAge {
            sent_ago: Some(Duration::from_secs(90)),
            received_ago: Some(Duration::from_secs(1)),
        };
        let peer = test_ant_peer(1);
        let other = test_ant_peer(2);
        let fresh = LinkTrafficAge {
            sent_ago: Some(Duration::from_secs(1)),
            received_ago: Some(Duration::from_secs(1)),
        };
        let now = Instant::now();
        let mut map = std::collections::HashMap::new();
        map.insert(
            peer,
            OneSidedRepair {
                both_stale_probe_at: Some(now),
                ..OneSidedRepair::default()
            },
        );

        let samples = [
            LinkAgeSample {
                peer,
                age: probe_made,
            },
            LinkAgeSample {
                peer: other,
                age: fresh,
            },
        ];
        assert!(
            plan_one_sided_repairs(&mut map, &samples, now).is_empty(),
            "the probe's own send does not act through the immediate rule"
        );
        assert!(
            map.contains_key(&peer),
            "the probe cooldown keeps the entry"
        );

        let samples = [
            LinkAgeSample {
                peer,
                age: real_inbound,
            },
            LinkAgeSample {
                peer: other,
                age: fresh,
            },
        ];
        map.get_mut(&peer).expect("entry").warned = false;
        assert_eq!(
            plan_one_sided_repairs(&mut map, &samples, now),
            vec![peer],
            "a real inbound direction still applies the immediate rule"
        );
    }

    /// #1419: a confirmed both-stale episode warns once across passes, an
    /// inconclusive verdict keeps its cooldown entry without dialling, and
    /// traffic on either direction is recovery.
    #[test]
    fn both_stale_episode_keeps_one_warning_and_the_probe_cooldown() {
        let stale = LinkTrafficAge {
            sent_ago: Some(Duration::from_secs(90)),
            received_ago: Some(Duration::from_secs(90)),
        };
        let fresh = LinkTrafficAge {
            sent_ago: Some(Duration::from_secs(1)),
            received_ago: Some(Duration::from_secs(1)),
        };
        let sample = |peer, age| LinkAgeSample { peer, age };
        let peer = test_ant_peer(1);
        let other = test_ant_peer(2);
        let now = Instant::now();

        let mut map = std::collections::HashMap::new();
        map.insert(
            peer,
            OneSidedRepair {
                last_attempt: None,
                warned: true,
                both_stale_probe_at: Some(now),
                both_stale_confirmed: true,
                both_stale_confirmed_at: Some(now),
                scheduler_cancel: None,
            },
        );
        let samples = [sample(peer, stale), sample(other, fresh)];
        assert_eq!(
            plan_one_sided_repairs(&mut map, &samples, now),
            vec![peer],
            "the confirmed both-stale peer is re-dialled"
        );
        assert!(
            map[&peer].warned,
            "a confirmed both-stale sample does not re-arm the warning"
        );
        assert_eq!(
            plan_one_sided_repairs(&mut map, &samples, now),
            vec![peer],
            "a second pass plans the same repair"
        );
        assert!(
            map[&peer].warned,
            "the second pass still does not re-arm the warning"
        );

        // The peer moves to the same-peer rule: one direction fresh again.
        // The confirmation ends, so the immediate rule owns the peer and
        // its WARN names one direction, not both.
        let one_sided = LinkTrafficAge {
            sent_ago: Some(Duration::from_secs(90)),
            received_ago: Some(Duration::from_secs(1)),
        };
        let one_sided_samples = [sample(peer, one_sided)];
        assert_eq!(
            plan_one_sided_repairs(&mut map, &one_sided_samples, now),
            vec![peer],
            "the immediate rule takes over"
        );
        assert!(
            !map[&peer].both_stale_confirmed,
            "a fresh direction ends the both-stale confirmation"
        );

        let recovered = [sample(peer, fresh)];
        plan_one_sided_repairs(&mut map, &recovered, now);
        assert!(!map[&peer].warned, "traffic on either direction recovers");
        assert!(
            !map[&peer].both_stale_confirmed,
            "recovery clears the confirmation"
        );

        let mut map = std::collections::HashMap::new();
        map.insert(
            peer,
            OneSidedRepair {
                last_attempt: None,
                warned: false,
                both_stale_probe_at: Some(now),
                both_stale_confirmed: false,
                both_stale_confirmed_at: None,
                scheduler_cancel: None,
            },
        );
        let quiet_node = [sample(peer, stale)];
        assert!(
            plan_one_sided_repairs(&mut map, &quiet_node, now).is_empty(),
            "an inconclusive verdict does not dial"
        );
        assert!(
            map.contains_key(&peer),
            "the cooldown keeps the entry for the next probe"
        );
    }

    /// #1419: a quiet peer stays connected. One direction stale and the other
    /// fresh on that same peer is one-sided, and the repair dials once.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn issue1419_quiet_peer_stays_up_and_same_peer_one_sided_redials_once() {
        let plane = "issue1419-one-sided";
        let fabric = sim::SimFabric::new(1419);
        sim::register(plane, &fabric);
        let config = |host: u8| NetworkConfig {
            bind_addr: Some(SocketAddr::from(([198, 18, 0, host], 5483))),
            network_id: Some(plane.to_string()),
            bootstrap_nodes: Vec::new(),
            mdns_enabled: false,
            port_mapping_enabled: false,
            ..NetworkConfig::default()
        };
        let a = NetworkNode::new(config(1), None, None).await.unwrap();
        let b = NetworkNode::new(config(2), None, None).await.unwrap();
        let c = NetworkNode::new(config(3), None, None).await.unwrap();
        let peer_b = a
            .connect_addr(SocketAddr::from(([198, 18, 0, 2], 5483)))
            .await
            .unwrap();
        let peer_c = a
            .connect_addr(SocketAddr::from(([198, 18, 0, 3], 5483)))
            .await
            .unwrap();
        assert_eq!(peer_b, b.peer_id());
        assert_eq!(peer_c, c.peer_id());

        let a_link = Arc::clone(a.sim_link.as_ref().expect("sim link"));
        let b_link = Arc::clone(b.sim_link.as_ref().expect("sim link"));
        let c_link = Arc::clone(c.sim_link.as_ref().expect("sim link"));
        let peer_a = a.peer_id();
        a_link.send(&peer_b, b"\x7fab").unwrap();
        b_link.send(&peer_a, b"\x7fba").unwrap();
        a_link.send(&peer_c, b"\x7fac").unwrap();
        c_link.send(&peer_a, b"\x7fca").unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;

        tokio::time::sleep(ONE_SIDED_STALE + Duration::from_secs(10)).await;
        a_link.send(&peer_c, b"\x7fac2").unwrap();
        c_link.send(&peer_a, b"\x7fca2").unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;

        let quiet = a.connected_link_ages().await;
        assert!(
            one_sided_peer_ids_from(&quiet).is_empty(),
            "B is quiet on both directions while C is fresh, so B stays up"
        );
        let probes_before = a.one_sided_probes.load(Ordering::Relaxed);
        let resolved = a.resolve_one_sided_peers(&quiet).await;
        assert_eq!(
            a.one_sided_probes.load(Ordering::Relaxed),
            probes_before + 1,
            "the quiet peer is probed once"
        );
        assert!(
            resolved.is_empty(),
            "a quiet link answers the liveness probe, so B stays up"
        );
        a.repair_one_sided_links(&quiet).await;
        assert_eq!(
            a.one_sided_redials.load(Ordering::Relaxed),
            0,
            "a quiet peer is not re-dialled"
        );
        assert!(
            a.is_connected(&peer_b).await,
            "a quiet peer stays connected"
        );

        b_link.send(&peer_a, b"\x7fba-fresh").unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        let samples = a.connected_link_ages().await;
        let stale = one_sided_peer_ids_from(&samples);
        assert_eq!(
            stale,
            vec![peer_b],
            "A's send to B is stale and A's receive from B is fresh"
        );

        a.repair_one_sided_links(&samples).await;
        assert_eq!(
            a.one_sided_redials.load(Ordering::Relaxed),
            1,
            "the repair dials once"
        );
        a.repair_one_sided_links(&samples).await;
        assert_eq!(
            a.one_sided_redials.load(Ordering::Relaxed),
            1,
            "a second pass inside the backoff does not dial"
        );
        assert_eq!(
            a.try_connection_generation(&peer_b).unwrap(),
            b.try_connection_generation(&peer_a).unwrap(),
            "both ends agree on one winner after the re-dial"
        );

        let since = fabric.now();
        a_link
            .send(&peer_b, b"\x7fhealed-ab")
            .expect("A to B is admitted after the re-dial");
        b_link
            .send(&peer_a, b"\x7fhealed-ba")
            .expect("B to A is admitted after the re-dial");
        tokio::time::sleep(Duration::from_millis(20)).await;
        let a_to_b = fabric.delivered_from_since(&peer_a, since);
        let b_to_a = fabric.delivered_from_since(&peer_b, since);
        assert!(
            a_to_b.iter().any(|(dst, _, _)| *dst == peer_b.0),
            "A's bytes reach B after the re-dial (deliveries: {})",
            a_to_b.len()
        );
        assert!(
            b_to_a.iter().any(|(dst, _, _)| *dst == peer_a.0),
            "B's bytes reach A after the re-dial (deliveries: {})",
            b_to_a.len()
        );

        a.try_shutdown().await.unwrap();
        b.try_shutdown().await.unwrap();
        c.try_shutdown().await.unwrap();
    }

    /// #1419: a one-ended winner, not a healthy link with aged timestamps.
    /// Sends from the moved end fail. The other end can still deliver, so
    /// the link is degraded. One repair restores both directions.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn issue1419_one_ended_winner_is_repaired_once() {
        let plane = "issue1419-winner";
        let fabric = sim::SimFabric::new(1420);
        sim::register(plane, &fabric);
        let config = |host: u8| NetworkConfig {
            bind_addr: Some(SocketAddr::from(([198, 18, 0, host], 5483))),
            network_id: Some(plane.to_string()),
            bootstrap_nodes: Vec::new(),
            mdns_enabled: false,
            port_mapping_enabled: false,
            ..NetworkConfig::default()
        };
        let a = NetworkNode::new(config(1), None, None).await.unwrap();
        let b = NetworkNode::new(config(2), None, None).await.unwrap();
        let peer_b = a
            .connect_addr(SocketAddr::from(([198, 18, 0, 2], 5483)))
            .await
            .unwrap();
        assert_eq!(peer_b, b.peer_id());
        let a_link = Arc::clone(a.sim_link.as_ref().expect("sim link"));
        let b_link = Arc::clone(b.sim_link.as_ref().expect("sim link"));
        let peer_a = a.peer_id();
        a_link.send(&peer_b, b"\x7fab").unwrap();
        b_link.send(&peer_a, b"\x7fba").unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;

        let (old, new) = fabric
            .supersede_one_sided_for_test(&peer_a, &peer_b)
            .expect("the A-B link exists");
        assert_ne!(old, new);
        assert_eq!(
            fabric.one_sided_winner_for_test(&peer_a, &peer_b),
            Some((peer_a.0, new)),
            "the fault moves A's winner only"
        );
        assert!(
            a_link.send(&peer_b, b"\x7fab-blocked").is_err(),
            "A cannot send on the moved winner"
        );
        b_link.send(&peer_a, b"\x7fba-live").unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;

        tokio::time::sleep(ONE_SIDED_STALE + Duration::from_secs(10)).await;
        b_link.send(&peer_a, b"\x7fba-fresh").unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        let samples = a.connected_link_ages().await;
        assert_eq!(
            one_sided_peer_ids_from(&samples),
            vec![peer_b],
            "A's send is stale and A's receive is fresh, so /health and /status are degraded"
        );
        assert_ne!(
            a.try_connection_generation(&peer_b).unwrap(),
            b.try_connection_generation(&peer_a).unwrap(),
            "the two ends do not share a winner before the repair"
        );

        a.repair_one_sided_links(&samples).await;
        assert_eq!(a.one_sided_warnings.load(Ordering::Relaxed), 1);
        assert_eq!(
            a.one_sided_redials.load(Ordering::Relaxed),
            1,
            "the repair dials once"
        );
        a.repair_one_sided_links(&samples).await;
        assert_eq!(
            a.one_sided_redials.load(Ordering::Relaxed),
            1,
            "a second pass inside the backoff does not dial"
        );
        assert_eq!(
            fabric.one_sided_winner_for_test(&peer_a, &peer_b),
            None,
            "the re-dial installs one shared winner"
        );
        assert_eq!(
            a.try_connection_generation(&peer_b).unwrap(),
            b.try_connection_generation(&peer_a).unwrap(),
            "both ends agree on that winner"
        );

        let since = fabric.now();
        a_link
            .send(&peer_b, b"\x7fhealed-ab")
            .expect("A to B is admitted after the re-dial");
        b_link
            .send(&peer_a, b"\x7fhealed-ba")
            .expect("B to A is admitted after the re-dial");
        tokio::time::sleep(Duration::from_millis(20)).await;
        let a_to_b = fabric.delivered_from_since(&peer_a, since);
        let b_to_a = fabric.delivered_from_since(&peer_b, since);
        assert!(
            a_to_b.iter().any(|(dst, _, _)| *dst == peer_b.0),
            "A's bytes reach B after the re-dial (deliveries: {})",
            a_to_b.len()
        );
        assert!(
            b_to_a.iter().any(|(dst, _, _)| *dst == peer_a.0),
            "B's bytes reach A after the re-dial (deliveries: {})",
            b_to_a.len()
        );

        a.try_shutdown().await.unwrap();
        b.try_shutdown().await.unwrap();
    }

    /// #1419: the original eph `r0481pre-e2e` shape. Both directions of
    /// one peer are stale (610 s / 725 s against sub-2 s peers) after a
    /// relay superseded the winner on this side only. The pure rule alone
    /// cannot see it. The liveness probe fails on the moved winner, the
    /// peer is degraded, and one bounded re-dial restores both directions.
    /// The confirmed failure stays in the view when the other peers go
    /// quiet, and the healed link leaves the view.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn issue1419_both_directions_stale_link_is_probed_degraded_and_repaired_once() {
        let plane = "issue1419-both-stale";
        let fabric = sim::SimFabric::new(1419);
        sim::register(plane, &fabric);
        let config = |host: u8| NetworkConfig {
            bind_addr: Some(SocketAddr::from(([198, 18, 0, host], 5483))),
            network_id: Some(plane.to_string()),
            bootstrap_nodes: Vec::new(),
            mdns_enabled: false,
            port_mapping_enabled: false,
            ..NetworkConfig::default()
        };
        let a = NetworkNode::new(config(1), None, None).await.unwrap();
        let b = NetworkNode::new(config(2), None, None).await.unwrap();
        let c = NetworkNode::new(config(3), None, None).await.unwrap();
        let peer_b = a
            .connect_addr(SocketAddr::from(([198, 18, 0, 2], 5483)))
            .await
            .unwrap();
        let peer_c = a
            .connect_addr(SocketAddr::from(([198, 18, 0, 3], 5483)))
            .await
            .unwrap();
        assert_eq!(peer_b, b.peer_id());
        assert_eq!(peer_c, c.peer_id());
        let a_link = Arc::clone(a.sim_link.as_ref().expect("sim link"));
        let b_link = Arc::clone(b.sim_link.as_ref().expect("sim link"));
        let c_link = Arc::clone(c.sim_link.as_ref().expect("sim link"));
        let peer_a = a.peer_id();
        a_link.send(&peer_b, b"\x7fab").unwrap();
        b_link.send(&peer_a, b"\x7fba").unwrap();
        a_link.send(&peer_c, b"\x7fac").unwrap();
        c_link.send(&peer_a, b"\x7fca").unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;

        let (old, new) = fabric
            .supersede_one_sided_for_test(&peer_a, &peer_b)
            .expect("the A-B link exists");
        assert_ne!(old, new);
        assert!(
            a_link.send(&peer_b, b"\x7fab-blocked").is_err(),
            "A cannot send on the moved winner"
        );

        // Neither A nor B touches the A-B link again, so both directions go
        // stale together while A-C keeps flowing.
        tokio::time::sleep(ONE_SIDED_STALE + Duration::from_secs(10)).await;
        a_link.send(&peer_c, b"\x7fac2").unwrap();
        c_link.send(&peer_a, b"\x7fca2").unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;

        let samples = a.connected_link_ages().await;
        assert!(
            one_sided_peer_ids_from(&samples).is_empty(),
            "the pure rule cannot see a both-directions-stale link"
        );
        let degraded = a.resolve_one_sided_peers(&samples).await;
        assert_eq!(
            degraded,
            vec![peer_b],
            "the failed liveness probe degrades the both-directions-stale link"
        );

        // Every peer now goes quiet together. The confirmation inside its
        // window keeps B degraded without a new probe; C, never confirmed,
        // is not probed at all on a quiet node.
        tokio::time::sleep(ONE_SIDED_STALE + Duration::from_secs(10)).await;
        let quiet_samples = a.connected_link_ages().await;
        let probes_before = a.one_sided_probes.load(Ordering::Relaxed);
        let still_degraded = a.resolve_one_sided_peers(&quiet_samples).await;
        assert_eq!(
            a.one_sided_probes.load(Ordering::Relaxed),
            probes_before,
            "the confirmation inside its window lists B without a new probe"
        );
        assert_eq!(
            still_degraded,
            vec![peer_b],
            "the confirmed failure stays degraded when other peers go quiet"
        );

        a.repair_one_sided_links(&quiet_samples).await;
        assert_eq!(
            a.one_sided_warnings.load(Ordering::Relaxed),
            1,
            "one WARN for the episode"
        );
        assert_eq!(
            a.one_sided_redials.load(Ordering::Relaxed),
            1,
            "the repair dials once"
        );
        a.repair_one_sided_links(&quiet_samples).await;
        assert_eq!(
            a.one_sided_redials.load(Ordering::Relaxed),
            1,
            "a second pass inside the backoff does not dial"
        );
        assert_eq!(
            a.one_sided_warnings.load(Ordering::Relaxed),
            1,
            "a second pass inside the episode does not warn again"
        );
        {
            let repairs = a.one_sided_repairs.lock().unwrap();
            assert!(
                !repairs[&peer_b].both_stale_confirmed,
                "the successful re-dial spends the probe verdict"
            );
            assert!(
                repairs[&peer_b].both_stale_probe_at.is_none(),
                "the spent verdict is probed fresh on the next pass"
            );
        }
        assert_eq!(
            fabric.one_sided_winner_for_test(&peer_a, &peer_b),
            None,
            "the re-dial installs one shared winner"
        );
        assert_eq!(
            a.try_connection_generation(&peer_b).unwrap(),
            b.try_connection_generation(&peer_a).unwrap(),
            "both ends agree on that winner"
        );

        let since = fabric.now();
        a_link
            .send(&peer_b, b"\x7fhealed-ab")
            .expect("A to B is admitted after the re-dial");
        b_link
            .send(&peer_a, b"\x7fhealed-ba")
            .expect("B to A is admitted after the re-dial");
        tokio::time::sleep(Duration::from_millis(20)).await;
        let a_to_b = fabric.delivered_from_since(&peer_a, since);
        let b_to_a = fabric.delivered_from_since(&peer_b, since);
        assert!(
            a_to_b.iter().any(|(dst, _, _)| *dst == peer_b.0),
            "A's bytes reach B after the re-dial (deliveries: {})",
            a_to_b.len()
        );
        assert!(
            b_to_a.iter().any(|(dst, _, _)| *dst == peer_a.0),
            "B's bytes reach A after the re-dial (deliveries: {})",
            b_to_a.len()
        );

        let healed_samples = a.connected_link_ages().await;
        let healed = a.resolve_one_sided_peers(&healed_samples).await;
        assert!(
            healed.is_empty(),
            "the healed link leaves the degraded set at once"
        );

        a.try_shutdown().await.unwrap();
        b.try_shutdown().await.unwrap();
        c.try_shutdown().await.unwrap();
    }

    /// #1419: a confirmation that expired, then an inconclusive re-probe,
    /// must not put the peer back on the degraded list. The probe leaves
    /// the expired verdict's flag in place; only a probe that names the
    /// link broken inside the window degrades.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn issue1419_inconclusive_probe_does_not_redegrade_an_expired_confirmation() {
        let plane = "issue1419-inconclusive-reprobe";
        let fabric = sim::SimFabric::new(1419);
        sim::register(plane, &fabric);
        let node = NetworkNode::new(
            NetworkConfig {
                bind_addr: Some(SocketAddr::from(([198, 18, 0, 1], 5483))),
                network_id: Some(plane.to_string()),
                bootstrap_nodes: Vec::new(),
                mdns_enabled: false,
                port_mapping_enabled: false,
                ..NetworkConfig::default()
            },
            None,
            None,
        )
        .await
        .unwrap();
        // Absent from the fabric, so the sim probe answers with the
        // not-connected error: inconclusive, not a link-naming failure.
        let absent = test_ant_peer(9);
        let expired = Instant::now()
            .checked_sub(ONE_SIDED_REDIAL_BACKOFF + Duration::from_secs(1))
            .expect("the host clock covers the 61 s window");
        {
            let mut repairs = node.one_sided_repairs.lock().unwrap();
            repairs.insert(
                absent,
                OneSidedRepair {
                    both_stale_probe_at: Some(expired),
                    both_stale_confirmed: true,
                    both_stale_confirmed_at: Some(expired),
                    ..OneSidedRepair::default()
                },
            );
        }
        let samples = [
            LinkAgeSample {
                peer: absent,
                age: LinkTrafficAge {
                    sent_ago: Some(Duration::from_secs(90)),
                    received_ago: Some(Duration::from_secs(90)),
                },
            },
            LinkAgeSample {
                peer: test_ant_peer(8),
                age: LinkTrafficAge {
                    sent_ago: Some(Duration::from_secs(1)),
                    received_ago: Some(Duration::from_secs(1)),
                },
            },
        ];
        let before = node.one_sided_probes.load(Ordering::Relaxed);
        let degraded = node.resolve_one_sided_peers(&samples).await;
        assert!(
            degraded.is_empty(),
            "an expired confirmation plus an inconclusive probe does not degrade: {degraded:?}"
        );
        assert_eq!(
            node.one_sided_probes.load(Ordering::Relaxed),
            before + 1,
            "the expired verdict earns one re-probe"
        );
        // The inconclusive probe keeps its cooldown entry: a second pass
        // neither probes again nor degrades.
        let degraded = node.resolve_one_sided_peers(&samples).await;
        assert!(
            degraded.is_empty(),
            "the cooldown pass after an inconclusive probe does not degrade: {degraded:?}"
        );
        assert_eq!(
            node.one_sided_probes.load(Ordering::Relaxed),
            before + 1,
            "a peer probed inside the window is not probed again"
        );
        {
            let repairs = node.one_sided_repairs.lock().unwrap();
            let entry = repairs.get(&absent).unwrap();
            assert!(
                entry.both_stale_probe_at.is_some_and(|at| at > expired),
                "the inconclusive probe moved the probe timestamp"
            );
        }
        node.try_shutdown().await.unwrap();
    }

    /// #1419: a probe that named the link broken stamps its own send, so
    /// the peer looks one-sided — not both-directions-stale — on the next
    /// tick. The live confirmation must still degrade the peer, the plan
    /// must keep the verdict, and the episode must not re-arm its WARN.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn issue1419_probe_made_one_sided_shape_keeps_the_degrade() {
        let plane = "issue1419-probe-masked";
        let fabric = sim::SimFabric::new(1419);
        sim::register(plane, &fabric);
        let config = |host: u8| NetworkConfig {
            bind_addr: Some(SocketAddr::from(([198, 18, 0, host], 5483))),
            network_id: Some(plane.to_string()),
            bootstrap_nodes: Vec::new(),
            mdns_enabled: false,
            port_mapping_enabled: false,
            ..NetworkConfig::default()
        };
        let a = NetworkNode::new(config(1), None, None).await.unwrap();
        let b = NetworkNode::new(config(2), None, None).await.unwrap();
        let c = NetworkNode::new(config(3), None, None).await.unwrap();
        let peer_b = a
            .connect_addr(SocketAddr::from(([198, 18, 0, 2], 5483)))
            .await
            .unwrap();
        let peer_c = a
            .connect_addr(SocketAddr::from(([198, 18, 0, 3], 5483)))
            .await
            .unwrap();
        assert_eq!(peer_b, b.peer_id());
        assert_eq!(peer_c, c.peer_id());
        let a_link = Arc::clone(a.sim_link.as_ref().expect("sim link"));
        let b_link = Arc::clone(b.sim_link.as_ref().expect("sim link"));
        let c_link = Arc::clone(c.sim_link.as_ref().expect("sim link"));
        let peer_a = a.peer_id();
        a_link.send(&peer_b, b"\x7fab").unwrap();
        b_link.send(&peer_a, b"\x7fba").unwrap();
        a_link.send(&peer_c, b"\x7fac").unwrap();
        c_link.send(&peer_a, b"\x7fca").unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;

        let (old, new) = fabric
            .supersede_one_sided_for_test(&peer_a, &peer_b)
            .expect("the A-B link exists");
        assert_ne!(old, new);
        tokio::time::sleep(ONE_SIDED_STALE + Duration::from_secs(10)).await;
        a_link.send(&peer_c, b"\x7fac2").unwrap();
        c_link.send(&peer_a, b"\x7fca2").unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;

        let samples = a.connected_link_ages().await;
        let degraded = a.resolve_one_sided_peers(&samples).await;
        assert_eq!(
            degraded,
            vec![peer_b],
            "the failed liveness probe degrades the both-directions-stale link"
        );
        let probes_after_confirm = a.one_sided_probes.load(Ordering::Relaxed);

        // The failed probe's own send is now the only fresh direction on
        // the A-B link: B looks one-sided, not both-directions-stale.
        let masked = a.connected_link_ages().await;
        let masked_b = masked
            .iter()
            .find(|sample| sample.peer == peer_b)
            .expect("B stays connected");
        assert!(
            masked_b.age.one_sided()
                && masked_b
                    .age
                    .sent_ago
                    .is_some_and(|ago| ago <= ONE_SIDED_FLOWING)
                && masked_b
                    .age
                    .received_ago
                    .is_some_and(|ago| ago >= ONE_SIDED_STALE),
            "the probe's own send leaves B looking one-sided: {:?}",
            masked_b.age
        );
        let still = a.resolve_one_sided_peers(&masked).await;
        assert_eq!(
            still,
            vec![peer_b],
            "a live confirmation stays degraded behind the probe-made one-sided shape"
        );
        assert_eq!(
            a.one_sided_probes.load(Ordering::Relaxed),
            probes_after_confirm,
            "the masked shape is not probed again inside the cooldown"
        );

        // The probe send age between the flowing and stale bounds —
        // neither one-sided nor both-directions-stale — must not open a
        // gap either: a stale receive with a live confirmation still
        // degrades.
        let mid_age = [LinkAgeSample {
            peer: peer_b,
            age: LinkTrafficAge {
                sent_ago: Some(Duration::from_secs(30)),
                received_ago: Some(Duration::from_secs(90)),
            },
        }];
        let still_mid = a.resolve_one_sided_peers(&mid_age).await;
        assert_eq!(
            still_mid,
            vec![peer_b],
            "a live confirmation stays degraded while the probe send ages between the bounds"
        );

        // The masked shape is planned, not just listed: the episode
        // warns once and the re-dial spends the verdict.
        a.repair_one_sided_links(&masked).await;
        assert_eq!(
            a.one_sided_redials.load(Ordering::Relaxed),
            1,
            "the masked shape plans the re-dial"
        );
        assert_eq!(
            a.one_sided_warnings.load(Ordering::Relaxed),
            1,
            "one WARN for the episode"
        );
        {
            let repairs = a.one_sided_repairs.lock().unwrap();
            assert!(
                !repairs[&peer_b].both_stale_confirmed,
                "the re-dial spends the verdict"
            );
        }
        let both_stale = [LinkAgeSample {
            peer: peer_b,
            age: LinkTrafficAge {
                sent_ago: Some(Duration::from_secs(90)),
                received_ago: Some(Duration::from_secs(90)),
            },
        }];
        a.repair_one_sided_links(&both_stale).await;
        assert_eq!(
            a.one_sided_redials.load(Ordering::Relaxed),
            1,
            "the spent verdict and the backoff hold further dials"
        );
        assert_eq!(
            a.one_sided_warnings.load(Ordering::Relaxed),
            1,
            "the spent verdict does not re-arm the WARN"
        );
        a.repair_one_sided_links(&both_stale).await;
        assert_eq!(
            a.one_sided_warnings.load(Ordering::Relaxed),
            1,
            "a second pass stays silent"
        );

        a.try_shutdown().await.unwrap();
        b.try_shutdown().await.unwrap();
        c.try_shutdown().await.unwrap();
    }

    /// #1419: a probe flight that arrives after teardown emptied the
    /// flight list is aborted at once. The abort is observable: the task
    /// itself never finishes.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn issue1419_late_probe_flight_is_aborted_not_tracked() {
        let plane = "issue1419-late-flight";
        let fabric = sim::SimFabric::new(1419);
        sim::register(plane, &fabric);
        let node = NetworkNode::new(
            NetworkConfig {
                bind_addr: Some(SocketAddr::from(([198, 18, 0, 1], 5483))),
                network_id: Some(plane.to_string()),
                bootstrap_nodes: Vec::new(),
                mdns_enabled: false,
                port_mapping_enabled: false,
                ..NetworkConfig::default()
            },
            None,
            None,
        )
        .await
        .unwrap();
        node.shutdown_state.started.store(true, Ordering::Release);
        let finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = Arc::clone(&finished);
        let flight = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(5)).await;
            flag.store(true, Ordering::Relaxed);
        });
        node.remember_one_sided_probe_flight(flight);
        assert!(
            node.one_sided_probe_flights.lock().unwrap().is_empty(),
            "a flight that arrives after teardown is not tracked"
        );
        // Past the flight's own sleep: an un-aborted task would have
        // finished and set the flag. The teardown gate is already closed,
        // so try_shutdown is not called again here.
        tokio::time::sleep(Duration::from_secs(10)).await;
        assert!(
            !finished.load(Ordering::Relaxed),
            "the late flight was aborted before it could finish"
        );
    }

    /// #1419: the per-tick probe budget counts flights still running
    /// from earlier ticks. Two stalled flights leave no budget for new
    /// probes, so a stalled probe cannot stack new probes behind it and
    /// squeeze other probe callers out of ant-quic's endpoint budget.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn issue1419_stalled_flights_reduce_the_next_tick_budget() {
        let plane = "issue1419-flight-budget";
        let fabric = sim::SimFabric::new(1419);
        sim::register(plane, &fabric);
        let node = NetworkNode::new(
            NetworkConfig {
                bind_addr: Some(SocketAddr::from(([198, 18, 0, 1], 5483))),
                network_id: Some(plane.to_string()),
                bootstrap_nodes: Vec::new(),
                mdns_enabled: false,
                port_mapping_enabled: false,
                ..NetworkConfig::default()
            },
            None,
            None,
        )
        .await
        .unwrap();
        node.pause_one_sided_probe_for_test(ONE_SIDED_PROBE_OUTER_TIMEOUT + Duration::from_secs(1));
        let quiet = LinkTrafficAge {
            sent_ago: Some(Duration::from_secs(90)),
            received_ago: Some(Duration::from_secs(90)),
        };
        let fresh = LinkTrafficAge {
            sent_ago: Some(Duration::from_secs(1)),
            received_ago: Some(Duration::from_secs(1)),
        };
        let samples = [
            LinkAgeSample {
                peer: test_ant_peer(8),
                age: fresh,
            },
            LinkAgeSample {
                peer: test_ant_peer(2),
                age: quiet,
            },
            LinkAgeSample {
                peer: test_ant_peer(3),
                age: quiet,
            },
            LinkAgeSample {
                peer: test_ant_peer(4),
                age: quiet,
            },
        ];
        let before = node.one_sided_probes.load(Ordering::Relaxed);
        node.resolve_one_sided_peers(&samples).await;
        assert_eq!(
            node.one_sided_probes.load(Ordering::Relaxed) - before,
            ONE_SIDED_PROBES_PER_TICK as u32,
            "the first tick starts its two probes"
        );
        assert_eq!(
            node.live_one_sided_probe_flights(),
            ONE_SIDED_PROBES_PER_TICK,
            "both flights are still live past their outer bound"
        );
        node.resolve_one_sided_peers(&samples).await;
        assert_eq!(
            node.one_sided_probes.load(Ordering::Relaxed) - before,
            ONE_SIDED_PROBES_PER_TICK as u32,
            "stalled flights leave no probe budget for the next tick"
        );
        node.try_shutdown().await.unwrap();
    }

    /// #1419: one health tick probes at most two both-stale candidates,
    /// inside ant-quic's four-slot endpoint probe budget. The rest keep
    /// their turn on the next tick, and a peer probed inside the window
    /// is not probed again before the window ends. The confirmation
    /// window runs on the real clock, which paused tokio time does not
    /// move, so the expired-window behaviour is covered by
    /// [`both_stale_inconclusive_probe_extends_no_confirmation`].
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn issue1419_probe_cap_and_window_cooldown() {
        let plane = "issue1419-probe-cap";
        let fabric = sim::SimFabric::new(1419);
        sim::register(plane, &fabric);
        let config = |host: u8| NetworkConfig {
            bind_addr: Some(SocketAddr::from(([198, 18, 0, host], 5483))),
            network_id: Some(plane.to_string()),
            bootstrap_nodes: Vec::new(),
            mdns_enabled: false,
            port_mapping_enabled: false,
            ..NetworkConfig::default()
        };
        let a = NetworkNode::new(config(1), None, None).await.unwrap();
        let mut quiet = Vec::new();
        for host in 2..=6 {
            let node = NetworkNode::new(config(host), None, None).await.unwrap();
            let peer = a
                .connect_addr(SocketAddr::from(([198, 18, 0, host], 5483)))
                .await
                .unwrap();
            assert_eq!(peer, node.peer_id());
            quiet.push((node, peer));
        }
        let c = NetworkNode::new(config(7), None, None).await.unwrap();
        let peer_c = a
            .connect_addr(SocketAddr::from(([198, 18, 0, 7], 5483)))
            .await
            .unwrap();
        let a_link = Arc::clone(a.sim_link.as_ref().expect("sim link"));
        let c_link = Arc::clone(c.sim_link.as_ref().expect("sim link"));
        let peer_a = a.peer_id();
        for (node, peer) in &quiet {
            a_link.send(peer, b"\x7fping").unwrap();
            node.sim_link
                .as_ref()
                .expect("sim link")
                .send(&peer_a, b"\x7fpong")
                .unwrap();
        }
        a_link.send(&peer_c, b"\x7fac").unwrap();
        c_link.send(&peer_a, b"\x7fca").unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;

        tokio::time::sleep(ONE_SIDED_STALE + Duration::from_secs(10)).await;
        a_link.send(&peer_c, b"\x7fac2").unwrap();
        c_link.send(&peer_a, b"\x7fca2").unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;

        let samples = a.connected_link_ages().await;
        let before = a.one_sided_probes.load(Ordering::Relaxed);
        let degraded = a.resolve_one_sided_peers(&samples).await;
        assert_eq!(
            a.one_sided_probes.load(Ordering::Relaxed) - before,
            ONE_SIDED_PROBES_PER_TICK as u32,
            "one tick probes at most two candidates"
        );
        assert!(degraded.is_empty(), "every quiet link answers");

        let degraded = a.resolve_one_sided_peers(&samples).await;
        assert_eq!(
            a.one_sided_probes.load(Ordering::Relaxed) - before,
            ONE_SIDED_PROBES_PER_TICK as u32 * 2,
            "the next two candidates keep their turn on the next tick"
        );
        assert!(degraded.is_empty());

        let degraded = a.resolve_one_sided_peers(&samples).await;
        assert_eq!(
            a.one_sided_probes.load(Ordering::Relaxed) - before,
            ONE_SIDED_PROBES_PER_TICK as u32 * 2 + 1,
            "the fifth candidate keeps its turn on the third tick"
        );
        assert!(degraded.is_empty());

        a.resolve_one_sided_peers(&samples).await;
        assert_eq!(
            a.one_sided_probes.load(Ordering::Relaxed) - before,
            ONE_SIDED_PROBES_PER_TICK as u32 * 2 + 1,
            "a peer probed inside the window is not probed again"
        );

        a.try_shutdown().await.unwrap();
        for (node, _) in quiet {
            node.try_shutdown().await.unwrap();
        }
        c.try_shutdown().await.unwrap();
    }

    /// #1419: a probe that cannot finish inside the outer bound counts as
    /// a probe timeout, so the refresher tick stays bounded and the link
    /// is degraded.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn issue1419_probe_outer_bound_counts_as_timeout() {
        let plane = "issue1419-probe-outer";
        let fabric = sim::SimFabric::new(1419);
        sim::register(plane, &fabric);
        let config = |host: u8| NetworkConfig {
            bind_addr: Some(SocketAddr::from(([198, 18, 0, host], 5483))),
            network_id: Some(plane.to_string()),
            bootstrap_nodes: Vec::new(),
            mdns_enabled: false,
            port_mapping_enabled: false,
            ..NetworkConfig::default()
        };
        let a = NetworkNode::new(config(1), None, None).await.unwrap();
        let b = NetworkNode::new(config(2), None, None).await.unwrap();
        let c = NetworkNode::new(config(3), None, None).await.unwrap();
        let peer_b = a
            .connect_addr(SocketAddr::from(([198, 18, 0, 2], 5483)))
            .await
            .unwrap();
        let peer_c = a
            .connect_addr(SocketAddr::from(([198, 18, 0, 3], 5483)))
            .await
            .unwrap();
        let a_link = Arc::clone(a.sim_link.as_ref().expect("sim link"));
        let b_link = Arc::clone(b.sim_link.as_ref().expect("sim link"));
        let c_link = Arc::clone(c.sim_link.as_ref().expect("sim link"));
        let peer_a = a.peer_id();
        a_link.send(&peer_b, b"\x7fab").unwrap();
        b_link.send(&peer_a, b"\x7fba").unwrap();
        a_link.send(&peer_c, b"\x7fac").unwrap();
        c_link.send(&peer_a, b"\x7fca").unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;

        tokio::time::sleep(ONE_SIDED_STALE + Duration::from_secs(10)).await;
        a_link.send(&peer_c, b"\x7fac2").unwrap();
        c_link.send(&peer_a, b"\x7fca2").unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;

        a.pause_one_sided_probe_for_test(ONE_SIDED_PROBE_OUTER_TIMEOUT + Duration::from_secs(1));
        let samples = a.connected_link_ages().await;
        let before = a.one_sided_probes.load(Ordering::Relaxed);
        let degraded = a.resolve_one_sided_peers(&samples).await;
        assert_eq!(
            a.one_sided_probes.load(Ordering::Relaxed) - before,
            1,
            "the stalled candidate is probed once"
        );
        assert_eq!(
            degraded,
            vec![peer_b],
            "a probe past the outer bound counts as a probe timeout"
        );
        {
            let repairs = a.one_sided_repairs.lock().unwrap();
            assert!(
                repairs[&peer_b].both_stale_confirmed,
                "the elapsed case is recorded as a confirmed timeout"
            );
        }
        assert_eq!(
            a.one_sided_probe_flights.lock().unwrap().len(),
            1,
            "the detached flight that outlived its outer bound is tracked"
        );

        // Abort, not just join: the flight's probe is paused for one
        // second past the outer bound, so a shutdown that only waited it
        // out would advance the paused clock by that much.
        let shutdown_started = tokio::time::Instant::now();
        a.try_shutdown().await.unwrap();
        let shutdown_elapsed = tokio::time::Instant::now() - shutdown_started;
        assert!(
            shutdown_elapsed < Duration::from_secs(1),
            "shutdown aborts the stalled flight instead of waiting it out ({shutdown_elapsed:?})"
        );
        assert!(
            a.one_sided_probe_flights.lock().unwrap().is_empty(),
            "shutdown aborts and joins the detached probe flight"
        );
        let probes_after = a.one_sided_probes.load(Ordering::Relaxed);
        a.resolve_one_sided_peers(&samples).await;
        assert_eq!(
            a.one_sided_probes.load(Ordering::Relaxed),
            probes_after,
            "a resolve after teardown starts no probe"
        );
        assert!(
            a.one_sided_probe_flights.lock().unwrap().is_empty(),
            "no flight outlives shutdown"
        );
        b.try_shutdown().await.unwrap();
        c.try_shutdown().await.unwrap();
    }

    /// #1419: a sample that omits the peer is not recovery. A quiet
    /// connected peer is recovery: it clears the warning and keeps the
    /// 60 s timestamp. A finished repair drops its dial permit.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn issue1419_inconclusive_sample_keeps_backoff_and_warning() {
        let plane = "issue1419-backoff";
        let fabric = sim::SimFabric::new(1419);
        sim::register(plane, &fabric);
        let node = NetworkNode::new(
            NetworkConfig {
                bind_addr: Some(SocketAddr::from(([198, 18, 0, 1], 5483))),
                network_id: Some(plane.to_string()),
                bootstrap_nodes: Vec::new(),
                mdns_enabled: false,
                port_mapping_enabled: false,
                ..NetworkConfig::default()
            },
            None,
            None,
        )
        .await
        .unwrap();
        let broken = test_ant_peer(2);
        let one_sided = LinkTrafficAge {
            sent_ago: Some(Duration::from_secs(90)),
            received_ago: Some(Duration::from_secs(1)),
        };
        let quiet = LinkTrafficAge {
            sent_ago: Some(Duration::from_secs(90)),
            received_ago: Some(Duration::from_secs(90)),
        };
        let fresh = LinkTrafficAge {
            sent_ago: Some(Duration::from_secs(1)),
            received_ago: Some(Duration::from_secs(1)),
        };
        let conclusive = [LinkAgeSample {
            peer: broken,
            age: one_sided,
        }];
        node.repair_one_sided_links(&conclusive).await;
        assert_eq!(node.one_sided_redials.load(Ordering::Relaxed), 1);
        assert_eq!(node.one_sided_warnings.load(Ordering::Relaxed), 1);
        assert_eq!(
            node.one_sided_dial_gate_count(),
            0,
            "a finished repair drops the dial permit"
        );

        node.repair_one_sided_links(&[]).await;
        assert_eq!(
            node.one_sided_redials.load(Ordering::Relaxed),
            1,
            "an empty sample must not dial"
        );
        assert_eq!(
            node.one_sided_warnings.load(Ordering::Relaxed),
            1,
            "an empty sample must not clear the warning"
        );
        node.repair_one_sided_links(&conclusive).await;
        assert_eq!(
            node.one_sided_redials.load(Ordering::Relaxed),
            1,
            "the same one-sided peer stays inside the backoff"
        );
        assert_eq!(
            node.one_sided_warnings.load(Ordering::Relaxed),
            1,
            "the warning stays armed without recovery"
        );

        node.repair_one_sided_links(&[LinkAgeSample {
            peer: broken,
            age: quiet,
        }])
        .await;
        assert_eq!(
            node.one_sided_redials.load(Ordering::Relaxed),
            1,
            "a quiet peer must not dial"
        );

        node.repair_one_sided_links(&conclusive).await;
        assert_eq!(
            node.one_sided_warnings.load(Ordering::Relaxed),
            2,
            "a quiet sample clears the warning, so the next episode warns"
        );
        assert_eq!(
            node.one_sided_redials.load(Ordering::Relaxed),
            1,
            "recovery does not erase the 60s backoff"
        );

        node.repair_one_sided_links(&[LinkAgeSample {
            peer: broken,
            age: fresh,
        }])
        .await;
        let parked = test_ant_peer(9);
        let held = node.one_sided_dial_gate(parked);
        node.repair_one_sided_links(&[]).await;
        assert_eq!(
            node.one_sided_dial_gate_count(),
            1,
            "a held permit stays after the peer is gone"
        );
        drop(held);
        node.repair_one_sided_links(&[]).await;
        assert_eq!(
            node.one_sided_dial_gate_count(),
            0,
            "the permit drops after the last holder releases it"
        );
        node.try_shutdown().await.unwrap();
    }

    /// #1419: the repair's Transport disconnect arms the production
    /// reconnect scheduler. That scheduler must not dial inside the 60 s
    /// repair backoff. The counter is the scheduler's phase-2 dial, not
    /// the repair helper.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn issue1419_scheduler_does_not_dial_inside_repair_backoff() {
        let plane = "issue1419-scheduler";
        let fabric = sim::SimFabric::new(1419);
        sim::register(plane, &fabric);
        let config = |host: u8| NetworkConfig {
            bind_addr: Some(SocketAddr::from(([198, 18, 0, host], 5483))),
            network_id: Some(plane.to_string()),
            bootstrap_nodes: Vec::new(),
            mdns_enabled: false,
            port_mapping_enabled: false,
            ..NetworkConfig::default()
        };
        let a = Arc::new(NetworkNode::new(config(1), None, None).await.unwrap());
        let b = NetworkNode::new(config(2), None, None).await.unwrap();
        let c = NetworkNode::new(config(3), None, None).await.unwrap();
        let peer_b = a
            .connect_addr(SocketAddr::from(([198, 18, 0, 2], 5483)))
            .await
            .unwrap();
        let peer_c = a
            .connect_addr(SocketAddr::from(([198, 18, 0, 3], 5483)))
            .await
            .unwrap();
        let a_link = Arc::clone(a.sim_link.as_ref().expect("sim link"));
        let b_link = Arc::clone(b.sim_link.as_ref().expect("sim link"));
        let c_link = Arc::clone(c.sim_link.as_ref().expect("sim link"));
        let peer_a = a.peer_id();
        a_link.send(&peer_b, b"\x7fab").unwrap();
        b_link.send(&peer_a, b"\x7fba").unwrap();
        a_link.send(&peer_c, b"\x7fac").unwrap();
        c_link.send(&peer_a, b"\x7fca").unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        tokio::time::sleep(ONE_SIDED_STALE + Duration::from_secs(10)).await;
        b_link.send(&peer_a, b"\x7fba-fresh").unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;

        {
            let mut dials = crate::RECONNECT_PHASE2_DIALS
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            dials.remove(&peer_b.0);
        }
        a.pause_one_sided_redial_for_test(Duration::from_secs(2));

        let mut events = a.subscribe();
        let token = tokio_util::sync::CancellationToken::new();
        let listen_token = token.clone();
        let network = Arc::clone(&a);
        let cache = Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::<
            crate::identity::MachineId,
            crate::DiscoveredMachine,
        >::new()));
        let tracker: crate::ReconnectTracker =
            Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
        let listener_cache = Arc::clone(&cache);
        let listener_tracker = Arc::clone(&tracker);
        let cancel = listen_token.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    event = events.recv() => match event {
                        Ok(NetworkEvent::PeerDisconnected { peer_id, reason })
                            if reason.reconnect_eligible() =>
                        {
                            crate::schedule_reconnect(
                                Arc::clone(&network),
                                Arc::clone(&listener_cache),
                                listen_token.clone(),
                                peer_id,
                                Arc::clone(&listener_tracker),
                                crate::DialClaims::default(),
                                Arc::new(crate::connect::ReconnectDiagnostics::new()),
                                crate::ReconnectClassifyContext::default(),
                            );
                        }
                        Ok(_) => {}
                        Err(_) => break,
                    },
                }
            }
        });
        tokio::task::yield_now().await;

        let repair_node = Arc::clone(&a);
        let repair = tokio::spawn(async move {
            let samples = repair_node.connected_link_ages().await;
            repair_node.repair_one_sided_links(&samples).await;
        });
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let phase2 = crate::RECONNECT_PHASE2_DIALS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&peer_b.0)
            .copied()
            .unwrap_or(0);
        assert_eq!(
            phase2, 0,
            "the reconnect scheduler must not dial inside the 60s repair backoff"
        );
        tokio::time::sleep(Duration::from_secs(2)).await;
        repair.await.unwrap();
        assert_eq!(
            a.one_sided_redials.load(Ordering::Relaxed),
            1,
            "the repair itself dials once"
        );
        token.cancel();
        a.try_shutdown().await.unwrap();
        b.try_shutdown().await.unwrap();
        c.try_shutdown().await.unwrap();
    }

    /// #1419: shutdown aborts the repair task and joins it. Cancellation
    /// clears the in-flight flag, and a later spawn does not start work.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn issue1419_shutdown_aborts_and_joins_the_repair() {
        let plane = "issue1419-shutdown";
        let fabric = sim::SimFabric::new(1419);
        sim::register(plane, &fabric);
        let node = Arc::new(
            NetworkNode::new(
                NetworkConfig {
                    bind_addr: Some(SocketAddr::from(([198, 18, 0, 1], 5483))),
                    network_id: Some(plane.to_string()),
                    bootstrap_nodes: Vec::new(),
                    mdns_enabled: false,
                    port_mapping_enabled: false,
                    ..NetworkConfig::default()
                },
                None,
                None,
            )
            .await
            .unwrap(),
        );
        node.pause_one_sided_redial_for_test(Duration::from_secs(30));
        let samples = vec![LinkAgeSample {
            peer: test_ant_peer(2),
            age: LinkTrafficAge {
                sent_ago: Some(Duration::from_secs(90)),
                received_ago: Some(Duration::from_secs(1)),
            },
        }];
        node.spawn_one_sided_repair(samples.clone());
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert!(
            node.one_sided_repair_is_inflight(),
            "the paused repair stays in flight until shutdown"
        );

        node.try_shutdown().await.unwrap();
        assert!(
            !node.one_sided_repair_is_inflight(),
            "cancelling the repair clears the in-flight flag"
        );
        assert_eq!(
            node.one_sided_redials.load(Ordering::Relaxed),
            0,
            "shutdown joins the repair before its dial"
        );

        node.spawn_one_sided_repair(samples);
        tokio::task::yield_now().await;
        assert!(
            !node.one_sided_repair_is_inflight(),
            "a spawn after shutdown does not start a repair"
        );
        assert_eq!(node.one_sided_redials.load(Ordering::Relaxed), 0);
    }

    fn reconnect_observation(
        peer: [u8; 32],
        map: &std::sync::Mutex<HashMap<[u8; 32], u32>>,
    ) -> u32 {
        map.lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&peer)
            .copied()
            .unwrap_or(0)
    }

    fn clear_reconnect_observations(peer: [u8; 32]) {
        for map in [
            &*crate::RECONNECT_PHASE1_DIALS,
            &*crate::RECONNECT_PHASE2_DIALS,
            &*crate::RECONNECT_CACHE_WAITS,
        ] {
            map.lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove(&peer);
        }
    }

    pub(super) fn discovered_for_reconnect(
        peer: [u8; 32],
        addr: SocketAddr,
    ) -> crate::DiscoveredMachine {
        crate::DiscoveredMachine {
            machine_id: crate::identity::MachineId(peer),
            addresses: vec![addr],
            announced_at: 0,
            last_seen: 0,
            machine_public_key: Vec::new(),
            nat_type: None,
            can_receive_direct: None,
            is_relay: None,
            is_coordinator: None,
            reachable_via: Vec::new(),
            relay_candidates: Vec::new(),
            machine_kem_public_key: None,
            placement_digests: Vec::new(),
            agent_ids: Vec::new(),
            user_ids: Vec::new(),
        }
    }

    /// Drive `schedule_reconnect` against a held discovery-cache lock.
    ///
    /// `claim_during_wait` claims the repair only after the scheduler has
    /// entered the cache read, which is the gap after both hold checks.
    async fn scheduler_dials_for_repair_claim(
        plane: &str,
        seed: u64,
        peer_byte: u8,
        address: Option<SocketAddr>,
        claim_during_wait: bool,
    ) -> (u32, u32) {
        let fabric = sim::SimFabric::new(seed);
        sim::register(plane, &fabric);
        let config = NetworkConfig {
            bind_addr: Some(SocketAddr::from(([198, 18, 0, peer_byte], 5483))),
            network_id: Some(plane.to_string()),
            bootstrap_nodes: Vec::new(),
            mdns_enabled: false,
            port_mapping_enabled: false,
            ..NetworkConfig::default()
        };
        let node = Arc::new(NetworkNode::new(config, None, None).await.unwrap());
        let peer = [peer_byte; 32];
        clear_reconnect_observations(peer);
        let cache = Arc::new(tokio::sync::RwLock::new(HashMap::<
            crate::identity::MachineId,
            crate::DiscoveredMachine,
        >::new()));
        if let Some(addr) = address {
            cache.write().await.insert(
                crate::identity::MachineId(peer),
                discovered_for_reconnect(peer, addr),
            );
        }
        let writer = cache.write().await;
        if !claim_during_wait {
            assert!(
                node.claim_one_sided_redial_for_test(&ant_quic::PeerId(peer)),
                "the repair claim must take the window"
            );
        }
        let token = tokio_util::sync::CancellationToken::new();
        let tracker: crate::ReconnectTracker = Arc::new(std::sync::Mutex::new(HashMap::new()));
        crate::schedule_reconnect(
            Arc::clone(&node),
            Arc::clone(&cache),
            token.clone(),
            peer,
            tracker,
            crate::DialClaims::default(),
            Arc::new(crate::connect::ReconnectDiagnostics::new()),
            crate::ReconnectClassifyContext::default(),
        );
        if claim_during_wait {
            let mut reached_cache = false;
            for _ in 0..40 {
                if reconnect_observation(peer, &crate::RECONNECT_CACHE_WAITS) >= 1 {
                    reached_cache = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            assert!(
                reached_cache,
                "the scheduler must be inside the discovery-cache read before the claim"
            );
            assert!(
                node.claim_one_sided_redial_for_test(&ant_quic::PeerId(peer)),
                "the repair claim must take the window during the cache wait"
            );
        } else {
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        drop(writer);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let phase1 = reconnect_observation(peer, &crate::RECONNECT_PHASE1_DIALS);
        let phase2 = reconnect_observation(peer, &crate::RECONNECT_PHASE2_DIALS);
        token.cancel();
        node.try_shutdown().await.unwrap();
        (phase1, phase2)
    }

    /// #1419: a hold that is already active when the scheduler starts
    /// produces no candidate dial and no fallback dial.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn issue1419_existing_repair_hold_blocks_scheduler_dials() {
        let (phase1, phase2) = scheduler_dials_for_repair_claim(
            "issue1419-hold",
            141_901,
            31,
            Some(SocketAddr::from(([198, 18, 0, 50], 5483))),
            false,
        )
        .await;
        assert_eq!(
            phase1, 0,
            "an existing repair hold must not start a discovery-cache dial"
        );
        assert_eq!(
            phase2, 0,
            "an existing repair hold must not start a bootstrap-cache dial"
        );
        assert_eq!(
            reconnect_observation([31; 32], &crate::RECONNECT_CACHE_WAITS),
            0,
            "an existing repair hold waits out the backoff before the cache read"
        );
    }

    /// #1419: a claim while the scheduler is blocked on a populated cache
    /// must not make the candidate call or the fallback call.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn issue1419_claim_during_populated_cache_wait_does_not_dial() {
        let (phase1, phase2) = scheduler_dials_for_repair_claim(
            "issue1419-populated",
            141_902,
            32,
            Some(SocketAddr::from(([198, 18, 0, 51], 5483))),
            true,
        )
        .await;
        assert_eq!(
            (phase1, phase2),
            (0, 0),
            "a claim during the populated-cache wait must not call phase 1 or phase 2"
        );
    }

    /// #1419: a claim while the scheduler is blocked on an empty cache
    /// must not make the fallback call.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn issue1419_claim_during_empty_cache_wait_does_not_dial() {
        let (phase1, phase2) =
            scheduler_dials_for_repair_claim("issue1419-empty", 141_903, 33, None, true).await;
        assert_eq!(phase1, 0, "an empty cache has no discovery-cache candidate");
        assert_eq!(
            phase2, 0,
            "a claim during the empty-cache wait must not call the fallback dial"
        );
    }

    /// A bounded-redial dial to an address with no listener counts an
    /// attempt and no success (#2612).
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn bounded_redial_failed_dial_counts_attempt_without_success() {
        let plane = "bounded-redial-failed";
        let fabric = sim::SimFabric::new(261_201);
        sim::register(plane, &fabric);
        let config = NetworkConfig {
            bind_addr: Some(SocketAddr::from(([198, 18, 0, 34], 5483))),
            network_id: Some(plane.to_string()),
            bootstrap_nodes: Vec::new(),
            mdns_enabled: false,
            port_mapping_enabled: false,
            ..NetworkConfig::default()
        };
        let node = Arc::new(NetworkNode::new(config, None, None).await.unwrap());
        let peer = [34; 32];
        clear_reconnect_observations(peer);
        let cache = Arc::new(tokio::sync::RwLock::new(HashMap::<
            crate::identity::MachineId,
            crate::DiscoveredMachine,
        >::new()));
        cache.write().await.insert(
            crate::identity::MachineId(peer),
            discovered_for_reconnect(peer, SocketAddr::from(([198, 18, 0, 52], 5483))),
        );
        let token = tokio_util::sync::CancellationToken::new();
        let tracker = Arc::new(std::sync::Mutex::new(HashMap::<
            [u8; 32],
            crate::ReconnectSlot,
        >::new()));
        let diagnostics = Arc::new(crate::connect::ReconnectDiagnostics::new());
        crate::schedule_reconnect(
            Arc::clone(&node),
            Arc::clone(&cache),
            token.clone(),
            peer,
            tracker,
            crate::DialClaims::default(),
            Arc::clone(&diagnostics),
            crate::ReconnectClassifyContext::default(),
        );
        // The second attempt starts only after the first dial returned.
        let mut counts = diagnostics.snapshot().bounded_redial;
        for _ in 0..600 {
            if counts.attempts >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            counts = diagnostics.snapshot().bounded_redial;
        }
        token.cancel();
        node.try_shutdown().await.unwrap();
        assert!(counts.attempts >= 2, "{counts:?}");
        assert_eq!(counts.successes, 0, "{counts:?}");
        assert_eq!(counts.superseded, 0, "{counts:?}");
    }

    #[test]
    fn test_default_bootstrap_peers_parseable() {
        // Verify all bootstrap peer strings are valid SocketAddrs
        for peer in DEFAULT_BOOTSTRAP_PEERS {
            peer.parse::<SocketAddr>()
                .unwrap_or_else(|_| panic!("Bootstrap peer '{}' is not a valid SocketAddr", peer));
        }
    }

    // ── Issue #1112: seed PeerId pinning ────────────────────────────────────

    #[test]
    fn issue1112_seed_list_content_is_unchanged() {
        // #1112: the seed list's public type is unchanged; pins live in
        // the separate SEED_PEER_ID_PINS table and must not change the
        // production seed list. #2094 (19 Nov 2026) removed the two
        // closed Hetzner hosts, so these are the exact 16 address strings
        // (ADR-0011: 4 hosts x {443, 5483} x {IPv4, IPv6}).
        const EXPECTED: &[&str] = &[
            "142.93.199.50:443",
            "147.182.234.192:443",
            "152.42.210.67:443",
            "170.64.176.102:443",
            "[2604:a880:400:d1:0:3:7db3:f001]:443",
            "[2604:a880:4:1d0:0:1:6ba1:f000]:443",
            "[2400:6180:0:d2:0:2:d30b:d000]:443",
            "[2400:6180:10:200::ba69:b000]:443",
            "142.93.199.50:5483",
            "147.182.234.192:5483",
            "152.42.210.67:5483",
            "170.64.176.102:5483",
            "[2604:a880:400:d1:0:3:7db3:f001]:5483",
            "[2604:a880:4:1d0:0:1:6ba1:f000]:5483",
            "[2400:6180:0:d2:0:2:d30b:d000]:5483",
            "[2400:6180:10:200::ba69:b000]:5483",
        ];
        assert_eq!(DEFAULT_BOOTSTRAP_PEERS, EXPECTED);
    }

    #[test]
    fn issue2094_closed_hetzner_hosts_are_in_no_seed_or_pin_list() {
        // #2094: the Helsinki and Nuremberg hosts were given up on
        // 19 Nov 2026 and their addresses may now belong to other people.
        // Neither host may come back as a seed hint or a pin row, in any
        // port or address family (v4-mapped forms included).
        const REMOVED_IPS: &[&str] = &[
            "65.21.157.229",
            "116.203.101.172",
            "2a01:4f9:c012:684b::1",
            "2a01:4f8:1c1a:31e6::1",
        ];
        let removed: Vec<std::net::IpAddr> = REMOVED_IPS
            .iter()
            .map(|ip| ip.parse().expect("removed IP parses"))
            .collect();
        let is_removed = |addr: &str| {
            let addr: SocketAddr = addr.parse().expect("seed address parses");
            removed.contains(&normalize_v4_mapped_addr(addr).ip())
        };
        for seed in DEFAULT_BOOTSTRAP_PEERS {
            assert!(!is_removed(seed), "closed host is still a seed: {seed}");
        }
        for pin in SEED_PEER_ID_PINS {
            assert!(
                !is_removed(pin.addr),
                "closed host still has a pin row: {}",
                pin.addr
            );
        }
    }

    #[test]
    fn issue2094_every_seed_address_is_pinned() {
        // #2094: the only two unpinned (cache-only, trust-on-first-use)
        // rows were the Hetzner IPv4 addresses. With those hosts gone,
        // every compiled-in seed address has exactly one pin row, so a
        // seed address answering with any other PeerId is a failed hint.
        assert_eq!(SEED_PEER_ID_PINS.len(), DEFAULT_BOOTSTRAP_PEERS.len());
        for seed in DEFAULT_BOOTSTRAP_PEERS {
            let addr: SocketAddr = seed.parse().expect("seed address parses");
            assert!(
                !pinned_peer_ids_in(SEED_PEER_ID_PINS, addr).is_empty(),
                "seed {seed} has no pin row"
            );
        }
    }

    #[test]
    fn issue1112_every_pinned_seed_address_has_exactly_one_pin() {
        // #1112: the pin table is filled per address. Every pinned row
        // must name a real seed address (byte-identical to its
        // DEFAULT_BOOTSTRAP_PEERS entry), a pinned address must appear in
        // exactly ONE row — a second row would be a silent override, not
        // an error — and a row must pin at least one PeerId (an empty set
        // is the unpinned/TOFU state and has no business in the table).
        for pin in SEED_PEER_ID_PINS {
            assert!(
                DEFAULT_BOOTSTRAP_PEERS.contains(&pin.addr),
                "pin row '{}' is not a DEFAULT_BOOTSTRAP_PEERS address",
                pin.addr
            );
            assert!(
                !pin.expected_peer_ids.is_empty(),
                "pin row '{}' pins no PeerId; remove the row to keep TOFU",
                pin.addr
            );
            let rows = SEED_PEER_ID_PINS
                .iter()
                .filter(|other| other.addr == pin.addr)
                .count();
            assert_eq!(
                rows, 1,
                "pin row '{}' must be the only row for that address",
                pin.addr
            );
            let mut ids = pin.expected_peer_ids.iter().collect::<Vec<_>>();
            ids.sort_unstable();
            ids.dedup();
            assert_eq!(
                ids.len(),
                pin.expected_peer_ids.len(),
                "pin row '{}' lists a PeerId twice",
                pin.addr
            );
        }
    }

    #[test]
    fn issue1112_seed_pin_check_drops_a_mismatched_answer() {
        // Acceptance (#1112): a seed address answering with an unexpected
        // PeerId is not treated as a bootstrap peer. `Mismatch` is the
        // verdict the join path turns into a dropped hint.
        let old_key = [0x11; 32];
        let new_key = [0x12; 32];
        let answered = [0x22; 32];
        // A rotation pins old and new together for the overlap window
        // (docs/trust-and-connectivity.md); both are accepted.
        let overlap_pin: [&[u8; 32]; 2] = [&old_key, &new_key];
        assert_eq!(
            seed_pin_check(&overlap_pin, old_key),
            SeedPinVerdict::Match(old_key)
        );
        assert_eq!(
            seed_pin_check(&overlap_pin, new_key),
            SeedPinVerdict::Match(new_key)
        );
        // An answer outside the pin set is a failed hint: dropped.
        assert_eq!(
            seed_pin_check(&overlap_pin, answered),
            SeedPinVerdict::Mismatch { answered }
        );
        // No pin: trust-on-first-use, behaviour unchanged.
        assert_eq!(seed_pin_check(&[], answered), SeedPinVerdict::Unpinned);
    }

    #[test]
    fn issue1112_pinned_lookup_resolves_only_pinned_seed_rows() {
        const PIN: [&[u8; 32]; 1] = [&[0x33; 32]];
        const ROTATION_PINS: [&[u8; 32]; 2] = [&[0x33; 32], &[0x34; 32]];
        let table = [
            SeedPeerPin {
                addr: "198.51.100.7:5483",
                expected_peer_ids: &PIN,
            },
            SeedPeerPin {
                addr: "198.51.100.8:5483",
                expected_peer_ids: &ROTATION_PINS,
            },
            SeedPeerPin {
                addr: "198.51.100.9:5483",
                expected_peer_ids: &[],
            },
        ];
        // A pinned row resolves to its pin set, old and new together.
        assert_eq!(
            pinned_peer_ids_in(&table, "198.51.100.7:5483".parse().unwrap()),
            &PIN[..]
        );
        assert_eq!(
            pinned_peer_ids_in(&table, "198.51.100.8:5483".parse().unwrap()),
            &ROTATION_PINS[..]
        );
        // An unpinned row and an unknown address resolve to an empty pin
        // set (TOFU).
        const NO_PINS: [&[u8; 32]; 0] = [];
        assert_eq!(
            pinned_peer_ids_in(&table, "198.51.100.9:5483".parse().unwrap()),
            &NO_PINS[..]
        );
        assert_eq!(
            pinned_peer_ids_in(&table, "198.51.100.10:5483".parse().unwrap()),
            &NO_PINS[..]
        );
        // The compiled-in table's live state: the first seed is pinned,
        // and a non-seed address resolves to no pin (TOFU). Since #2094
        // every seed row is pinned (see
        // `issue2094_every_seed_address_is_pinned`). The read goes to the
        // table itself, never the live `pinned_seed_peer_ids`: a seam
        // test holding the override in a shared libtest process must not
        // be able to mask these rows (Codex 23 Oct 2026 review).
        let first_seed: SocketAddr = DEFAULT_BOOTSTRAP_PEERS[0].parse().unwrap();
        assert!(!pinned_peer_ids_in(SEED_PEER_ID_PINS, first_seed).is_empty());
        assert!(
            pinned_peer_ids_in(SEED_PEER_ID_PINS, "198.51.100.10:5483".parse().unwrap()).is_empty()
        );
        // Review round 2: v4-mapped and plain forms of the same address
        // resolve to the same pin row.
        let table = [SeedPeerPin {
            addr: "198.51.100.7:5483",
            expected_peer_ids: &PIN,
        }];
        assert_eq!(
            pinned_peer_ids_in(&table, "198.51.100.7:5483".parse().unwrap()),
            &PIN[..]
        );
        assert_eq!(
            pinned_peer_ids_in(&table, "[::ffff:198.51.100.7]:5483".parse().unwrap()),
            &PIN[..]
        );
        let mapped_table = [SeedPeerPin {
            addr: "[::ffff:198.51.100.7]:5483",
            expected_peer_ids: &PIN,
        }];
        assert_eq!(
            pinned_peer_ids_in(&mapped_table, "198.51.100.7:5483".parse().unwrap()),
            &PIN[..]
        );
    }

    #[test]
    fn issue1112_gate_scopes_the_verdict_to_the_address_and_identity() {
        // Review round 5: the shared gate composes the pin lookup with
        // the verdict, so the selector (which sees inbound connections
        // the dial seam never gated) can validate the observed
        // (address, identity) pair itself.
        const PIN: [&[u8; 32]; 1] = [&[0x71; 32]];
        const OTHER: [u8; 32] = [0x72; 32];
        let table = [SeedPeerPin {
            addr: "198.51.100.7:5483",
            expected_peer_ids: &PIN,
        }];
        let pinned_addr: SocketAddr = "198.51.100.7:5483".parse().unwrap();
        let other_addr: SocketAddr = "198.51.100.99:5483".parse().unwrap();
        // Pinned address, member identity: admitted.
        assert!(matches!(
            seed_pin_gate_in(&table, pinned_addr, *PIN[0]),
            SeedPinVerdict::Match(_)
        ));
        // Pinned address, non-member identity: mismatch — the pair check
        // the selector runs on inbound connections.
        assert!(matches!(
            seed_pin_gate_in(&table, pinned_addr, OTHER),
            SeedPinVerdict::Mismatch { .. }
        ));
        // Unpinned address: TOFU regardless of identity.
        assert_eq!(
            seed_pin_gate_in(&table, other_addr, OTHER),
            SeedPinVerdict::Unpinned
        );
        // v4-mapped form of the pinned address resolves to the same row.
        assert!(matches!(
            seed_pin_gate_in(
                &table,
                "[::ffff:198.51.100.7]:5483".parse().unwrap(),
                *PIN[0]
            ),
            SeedPinVerdict::Match(_)
        ));
        // The compiled-in table is live: at a pinned seed a non-member
        // identity is a mismatch, and a non-seed address stays TOFU.
        // (Since #2094 no seed row is unpinned.)
        let pinned_seed: SocketAddr = DEFAULT_BOOTSTRAP_PEERS[0].parse().unwrap();
        assert!(matches!(
            seed_pin_gate(pinned_seed, OTHER),
            SeedPinVerdict::Mismatch { .. }
        ));
        assert_eq!(
            seed_pin_gate_in(
                SEED_PEER_ID_PINS,
                "198.51.100.10:443".parse().unwrap(),
                OTHER
            ),
            SeedPinVerdict::Unpinned
        );
    }

    #[test]
    fn issue1112_bootstrap_pin_set_membership_semantics() {
        // connect_bootstrap_addr's pinned-set path (#16), reused by the
        // join-path pinning (#1112): an empty set pins nothing; a non-empty
        // set admits only member identities.
        let mut set = std::collections::HashSet::new();
        assert!(
            bootstrap_pin_set_allows(&set, [0x44; 32]),
            "empty pinned set = trust-on-first-use (x0xd default)"
        );
        set.insert([0x44; 32]);
        assert!(bootstrap_pin_set_allows(&set, [0x44; 32]));
        assert!(!bootstrap_pin_set_allows(&set, [0x55; 32]));
    }

    // ── Issue #1112, review round 7: scoped rejections, teardown, guards ──

    /// A two-node sim-fabric pair (distinct plane per test so the global
    /// fabric registry stays isolated), joined by a real `connect_addr`
    /// dial: the seam, sessions and plane state are production paths.
    async fn issue1112_sim_pair(
        plane: &'static str,
        fabric_seed: u64,
    ) -> (NetworkNode, NetworkNode, SocketAddr) {
        let fabric = sim::SimFabric::new(fabric_seed);
        sim::register(plane, &fabric);
        let config = |host: u8| NetworkConfig {
            bind_addr: Some(SocketAddr::from(([198, 18, 0, host], 5483))),
            network_id: Some(plane.to_string()),
            bootstrap_nodes: Vec::new(),
            mdns_enabled: false,
            port_mapping_enabled: false,
            ..NetworkConfig::default()
        };
        let seed = NetworkNode::new(config(2), None, None).await.unwrap();
        let joiner = NetworkNode::new(config(1), None, None).await.unwrap();
        let seed_addr = SocketAddr::from(([198, 18, 0, 2], 5483));
        (seed, joiner, seed_addr)
    }

    /// Round 22: the sim pair with an in-memory (`persist(false)`)
    /// bootstrap cache on the JOINER, so the cached id-dial path
    /// (`connect_cached_peer`) runs end to end over the fabric — the
    /// production cache-config branch of the sim backend.
    async fn issue1112_sim_pair_with_joiner_cache(
        plane: &'static str,
        fabric_seed: u64,
    ) -> (NetworkNode, NetworkNode, SocketAddr) {
        let fabric = sim::SimFabric::new(fabric_seed);
        sim::register(plane, &fabric);
        let config = |host: u8| NetworkConfig {
            bind_addr: Some(SocketAddr::from(([198, 18, 0, host], 5483))),
            network_id: Some(plane.to_string()),
            bootstrap_nodes: Vec::new(),
            mdns_enabled: false,
            port_mapping_enabled: false,
            ..NetworkConfig::default()
        };
        let cache_config = ant_quic::BootstrapCacheConfig::builder()
            .persist(false)
            .build();
        let seed = NetworkNode::new(config(2), None, None).await.unwrap();
        let joiner = NetworkNode::new(config(1), Some(cache_config), None)
            .await
            .unwrap();
        let seed_addr = SocketAddr::from(([198, 18, 0, 2], 5483));
        (seed, joiner, seed_addr)
    }

    /// Review round 7 P2 (rejected seeds remain transport coordinators):
    /// the mismatch refusal must close the answered connection. ant-quic's
    /// coordinator selection reuses any live connection to a seed address
    /// and never consults x0x's rejection set, so a live leftover kept the
    /// rejected seed usable as transport assistance. Runtime-RED before
    /// round 7: the refusal only recorded state and the connection stayed
    /// open (`is_connected` still true after the refusal).
    #[tokio::test]
    async fn issue1112_mismatch_refusal_closes_the_answered_connection() {
        let plane = "issue1112-r7-teardown";
        let (seed, joiner, seed_addr) = issue1112_sim_pair(plane, 11_121).await;
        let seed_peer = joiner.connect_addr(seed_addr).await.unwrap();
        assert!(joiner.is_connected(&seed_peer).await);

        let link = joiner.node.read().await.clone().expect("live link");
        let err = joiner
            .refuse_seed_pin_mismatch(&link, seed_addr, &seed_peer, "test")
            .await;
        assert!(matches!(err, NetworkError::ConnectionFailed(_)));

        assert!(
            !joiner.is_connected(&seed_peer).await,
            "the pin-mismatched connection must not stay usable as coordinator/relay assistance"
        );
        // The bounded backoff refuses a re-dial of the rejected address
        // pre-socket. Runtime-RED before round 7: the re-dial succeeded.
        assert!(joiner.seed_pin_addr_rejected(seed_addr));
        assert!(
            joiner.connect_addr(seed_addr).await.is_err(),
            "the rejected address is not re-socketed inside the backoff window"
        );

        joiner.try_shutdown().await.unwrap();
        seed.try_shutdown().await.unwrap();
    }

    /// Review round 7: the rejection is a scoped, bounded, EXPIRING
    /// backoff, not a process-lifetime tombstone — once the window ends
    /// the address is dialable again (the operator may have re-keyed the
    /// host or fixed its pin row).
    #[tokio::test]
    async fn issue1112_rejection_backoff_expires_and_the_address_redials() {
        let plane = "issue1112-r7-expiry";
        let (seed, joiner, seed_addr) = issue1112_sim_pair(plane, 11_122).await;
        // A 20 ms window keeps the test real-time cheap.
        *joiner
            .test_seed_pin_rejection_ttl
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Duration::from_millis(20));
        let seed_peer = joiner.connect_addr(seed_addr).await.unwrap();
        let link = joiner.node.read().await.clone().expect("live link");
        let _ = joiner
            .refuse_seed_pin_mismatch(&link, seed_addr, &seed_peer, "test")
            .await;
        assert!(joiner.connect_addr(seed_addr).await.is_err());

        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(
            !joiner.seed_pin_addr_rejected(seed_addr),
            "the backoff window must expire"
        );
        assert!(
            joiner.connect_addr(seed_addr).await.is_ok(),
            "after the window the address is dialable again"
        );

        joiner.try_shutdown().await.unwrap();
        seed.try_shutdown().await.unwrap();
    }

    /// Review round 7 P2 (guarded sends can bypass a late rejection): the
    /// guarded-send policy is recomputed inside the post-`open_uni`
    /// callback, so a rejection that lands while the stream waits for
    /// credit refuses the bytes there. The state asserted between the two
    /// evaluations is exactly what the seam writes first — the rejection
    /// entry against the live session's generation, before the close
    /// lands. Runtime-RED before round 7: the callback recomputed only the
    /// suppression and plane terms, so the late rejection admitted bytes.
    #[tokio::test]
    async fn issue1112_guarded_send_recheck_refuses_a_late_rejection() {
        let plane = "issue1112-r7-delayed";
        let (seed, joiner, seed_addr) = issue1112_sim_pair(plane, 11_123).await;
        let seed_peer = joiner.connect_addr(seed_addr).await.unwrap();
        joiner.plane_handle_hello(seed_peer, plane).await;
        let link = joiner.node.read().await.clone().expect("live link");

        // The pre-wait refusal passes: nothing is rejected yet.
        assert!(
            joiner.guarded_send_policy_allows(&link, &seed_peer),
            "the clean session must pass the pre-wait policy"
        );

        // The rejection lands while open_uni() waits — between the two
        // policy evaluations — naming the live session's generation.
        let live_generation = link.current_connection_generation(&seed_peer);
        joiner.record_seed_pin_rejection(seed_addr, seed_peer.0, live_generation);

        // The post-wait recheck (the callback's evaluation) refuses.
        assert!(
            !joiner.guarded_send_policy_allows(&link, &seed_peer),
            "a rejection that landed during the stream wait must not admit gossip bytes"
        );

        joiner.try_shutdown().await.unwrap();
        seed.try_shutdown().await.unwrap();
    }

    /// Review round 7 P2 (rejection is identity-wide and completion-order
    /// dependent): the rejection is scoped to the mismatching
    /// address/session. A match at one address neither suppresses nor
    /// erases a mismatch recorded at another, in EITHER completion order.
    /// Runtime-RED before round 7: a match cleared the identity's whole
    /// rejection set (erasing the other address's mismatch) and a mismatch
    /// suppressed the identity's valid connection too.
    #[tokio::test]
    async fn issue1112_rejection_scoping_survives_both_completion_orders() {
        let plane = "issue1112-r7-scoping";
        let (seed, joiner, seed_addr) = issue1112_sim_pair(plane, 11_124).await;
        let seed_peer = joiner.connect_addr(seed_addr).await.unwrap();
        joiner.plane_handle_hello(seed_peer, plane).await;
        let link = joiner.node.read().await.clone().expect("live link");
        // The identity's VALID path: the live session, on its own
        // generation, at `seed_addr`. The bad path: a dial to
        // `mismatch_addr` answered the same identity outside its pins,
        // on another connection (generation 999 by construction).
        let mismatch_addr: SocketAddr = "198.51.100.99:5483".parse().unwrap();
        let mismatch_generation = 999;

        for mismatch_first in [true, false] {
            if mismatch_first {
                // Order 1: mismatch at the other address, THEN a match on
                // the valid path.
                joiner.record_seed_pin_rejection(
                    mismatch_addr,
                    seed_peer.0,
                    Some(mismatch_generation),
                );
                joiner.clear_seed_pin_rejection(seed_addr);
            } else {
                // Order 2: match on the valid path first, THEN the
                // mismatch at the other address.
                joiner.clear_seed_pin_rejection(seed_addr);
                joiner.record_seed_pin_rejection(
                    mismatch_addr,
                    seed_peer.0,
                    Some(mismatch_generation),
                );
            }
            assert!(
                joiner.seed_pin_addr_rejected(mismatch_addr),
                "a match at another address must not erase this address's rejection (order {mismatch_first})"
            );
            assert!(
                joiner.guarded_send_policy_allows(&link, &seed_peer),
                "the valid session (its own generation, another address) stays admitted (order {mismatch_first})"
            );
            joiner.clear_seed_pin_rejection(mismatch_addr);
        }

        // The same-address scope: an entry naming the LIVE session's
        // generation refuses it, and a later MATCH at that same address
        // (the seam's pair-scoped clear) lifts the refusal at once.
        let live_generation = link.current_connection_generation(&seed_peer);
        joiner.record_seed_pin_rejection(seed_addr, seed_peer.0, live_generation);
        assert!(!joiner.guarded_send_policy_allows(&link, &seed_peer));
        joiner.clear_seed_pin_rejection(seed_addr);
        assert!(joiner.guarded_send_policy_allows(&link, &seed_peer));

        // The any-connection clause (round 7): a NEW connection of the
        // identity on the rejected address — what an ant-quic internal
        // coordinator dial produces, on a generation the entry never saw —
        // is still refused where a frame or admission lookup names only
        // the peer. Runtime-RED without the clause: the fresh generation
        // slipped past the generation match.
        joiner.record_seed_pin_rejection(seed_addr, seed_peer.0, Some(mismatch_generation));
        assert!(
            joiner.seed_pin_rejected_session(&seed_peer).await,
            "a fresh connection on the rejected address must stay refused"
        );
        joiner.clear_seed_pin_rejection(seed_addr);

        joiner.try_shutdown().await.unwrap();
        seed.try_shutdown().await.unwrap();
    }

    /// Review round 7 P2 (cached capability evidence): the mismatch
    /// refusal evicts the answered identity from the shared bootstrap
    /// cache, so cache-reading coordinator selection
    /// (`select_coordinators`) cannot surface the rejected identity while
    /// the backoff lives. Runtime-RED before round 7: the cached row, with
    /// its capability record, survived the refusal.
    #[tokio::test]
    async fn issue1112_mismatch_refusal_evicts_cached_capability_evidence() {
        let dir = tempfile::tempdir().unwrap();
        let cache_dir = dir.path().join("peers");
        let cache_config = ant_quic::BootstrapCacheConfig::builder()
            .cache_dir(&cache_dir)
            .min_peers_to_save(1)
            .persist(false)
            .build();
        let node = NetworkNode::new(test_network_config(), Some(cache_config), None)
            .await
            .unwrap();
        let cache = node.bootstrap_cache().expect("shared endpoint cache");
        let rejected = test_ant_peer(0x77);
        let addr: SocketAddr = "198.51.100.7:5483".parse().unwrap();
        cache.add_seed(rejected, vec![addr]).await;
        cache
            .update_capabilities(
                &rejected,
                ant_quic::bootstrap_cache::PeerCapabilities {
                    supports_relay: true,
                    supports_coordination: true,
                    ..Default::default()
                },
            )
            .await;
        assert!(cache.get_peer(&rejected).await.is_some());

        let link = node.node.read().await.clone().expect("live link");
        let err = node
            .refuse_seed_pin_mismatch(&link, addr, &rejected, "test")
            .await;
        assert!(matches!(err, NetworkError::ConnectionFailed(_)));
        assert!(
            cache.get_peer(&rejected).await.is_none(),
            "the rejected identity's cached capability evidence must not survive the refusal"
        );

        node.try_shutdown().await.unwrap();
    }

    /// Round 8 (Claude finding 1): the seam itself, end to end, over a
    /// POPULATED pin table (test override): a pinned seed address that
    /// answers outside its pin set fails the dial, closes the connection,
    /// never emits `PeerConnected`, never writes the cache, and backs the
    /// address off. Runtime-RED before the injectable table: the seam's
    /// mismatch branch could not be exercised by any test.
    #[tokio::test]
    async fn issue1112_seam_refuses_a_mismatched_dial_end_to_end() {
        const NOT_THE_SEED: [u8; 32] = [0xAB; 32];
        const PINS: [SeedPeerPin; 1] = [SeedPeerPin {
            addr: "198.18.0.2:5483",
            expected_peer_ids: &[&NOT_THE_SEED],
        }];
        let plane = "issue1112-r8-seam";
        let (seed, joiner, seed_addr) = issue1112_sim_pair(plane, 11_131).await;
        let mut events = joiner.subscribe();
        let _pins = TestPinTableGuard::set(&PINS);

        let dial = joiner.connect_addr(seed_addr).await;
        assert!(
            matches!(dial, Err(NetworkError::ConnectionFailed(_))),
            "a pinned address answering outside its pin set is refused at the seam"
        );
        assert!(
            !joiner.is_connected(&seed.peer_id()).await,
            "the answered connection is closed, not left as transport assistance"
        );
        assert!(joiner.seed_pin_addr_rejected(seed_addr));
        assert!(
            joiner.connect_addr(seed_addr).await.is_err(),
            "the rejected address is not re-socketed inside the backoff"
        );
        // No bookkeeping ran: no PeerConnected event for the refused dial.
        while let Ok(event) = events.try_recv() {
            assert!(
                !matches!(
                    &event,
                    NetworkEvent::PeerConnected { peer_id, .. } if *peer_id == seed.peer_id().0
                ),
                "a refused dial must not emit PeerConnected"
            );
        }

        joiner.try_shutdown().await.unwrap();
        seed.try_shutdown().await.unwrap();
    }

    /// Round 22 (Codex P2: id dials answered outside the address seam):
    /// `connect_peer_with_addrs` — the peer-authenticated dial the
    /// cached loop and its no-hint fallback use — takes the seam's pin
    /// verdict on the ANSWERED connection's own remote address. A
    /// pinned seed address that answers outside its pin set is refused:
    /// backoff entry recorded, answered connection closed (no live
    /// transport-assistance path for ant-quic's coordinator selection),
    /// cache row evicted, dial failed. Runtime-RED before round 22: the
    /// dial returned Ok((seed_addr, seed)) and left the connection
    /// live.
    #[tokio::test]
    async fn issue1112_id_dial_landing_on_a_pinned_address_is_refused_and_closed() {
        const NOT_THE_SEED: [u8; 32] = [0xD1; 32];
        const PINS: [SeedPeerPin; 1] = [SeedPeerPin {
            addr: "198.18.0.2:5483",
            expected_peer_ids: &[&NOT_THE_SEED],
        }];
        let plane = "issue1112-r22-iddial";
        let (seed, joiner, seed_addr) = issue1112_sim_pair(plane, 11_141).await;
        let mut events = joiner.subscribe();
        let _pins = TestPinTableGuard::set(&PINS);

        let dial = joiner
            .connect_peer_with_addrs(seed.peer_id(), vec![seed_addr])
            .await;
        assert!(
            matches!(dial, Err(NetworkError::ConnectionFailed(_))),
            "a pinned address answering outside its pin set is refused on the id-dial path"
        );
        assert!(
            !joiner.is_connected(&seed.peer_id()).await,
            "the answered connection is closed, not left as transport assistance"
        );
        assert!(
            joiner.seed_pin_addr_rejected(seed_addr),
            "the refusal records the bounded address backoff"
        );
        // No bookkeeping ran: no PeerConnected event for the refused dial.
        while let Ok(event) = events.try_recv() {
            assert!(
                !matches!(
                    &event,
                    NetworkEvent::PeerConnected { peer_id, .. } if *peer_id == seed.peer_id().0
                ),
                "a refused id dial must not emit PeerConnected"
            );
        }

        joiner.try_shutdown().await.unwrap();
        seed.try_shutdown().await.unwrap();
    }

    /// Round 22 (Codex P2, mixed cache rows): the cached id dial never
    /// sockets a candidate the pin verdict refuses — a fully poisoned
    /// row (every address mismatches a pin set that excludes the
    /// identity) contributes no candidate at all: no socket, no
    /// answered connection, no PeerConnected, failed dial. Runtime-RED
    /// before round 22: `connect_cached_peer` dialled the row, returned
    /// Ok((seed_addr, seed)) and left the connection live.
    #[tokio::test]
    async fn issue1112_cached_dial_never_sockets_a_fully_poisoned_row() {
        const NOT_THE_SEED: [u8; 32] = [0xD2; 32];
        const PINS: [SeedPeerPin; 1] = [SeedPeerPin {
            addr: "198.18.0.2:5483",
            expected_peer_ids: &[&NOT_THE_SEED],
        }];
        let plane = "issue1112-r22-poisoned";
        let (seed, joiner, seed_addr) = issue1112_sim_pair_with_joiner_cache(plane, 11_142).await;
        let mut events = joiner.subscribe();
        let _pins = TestPinTableGuard::set(&PINS);
        // The poisoned row: the seed's own id at a pinned address whose
        // pin set excludes it (whatever wrote the row).
        let cache = joiner.bootstrap_cache.clone().expect("joiner cache");
        cache
            .add_from_connection(seed.peer_id(), vec![seed_addr], None)
            .await;
        assert!(
            cache.get_peer(&seed.peer_id()).await.is_some(),
            "the poisoned row exists"
        );

        let dial = joiner.connect_cached_peer(seed.peer_id()).await;
        assert!(
            matches!(dial, Err(NetworkError::ConnectionFailed(_))),
            "a fully poisoned row is never dialled"
        );
        assert!(
            !joiner.is_connected(&seed.peer_id()).await,
            "no connection was made to the rejected pair"
        );
        assert!(
            !joiner.seed_pin_addr_rejected(seed_addr),
            "the skip never sockets the pair, so no backoff entry is written"
        );
        while let Ok(event) = events.try_recv() {
            assert!(
                !matches!(
                    &event,
                    NetworkEvent::PeerConnected { peer_id, .. } if *peer_id == seed.peer_id().0
                ),
                "a skipped row must not emit PeerConnected"
            );
        }

        joiner.try_shutdown().await.unwrap();
        seed.try_shutdown().await.unwrap();
    }

    /// Round 22 companion (Codex P2: "test the complete mixed-row
    /// connection path"): a row listing a pinned address that excludes
    /// the identity AND the identity's own valid address reaches the
    /// VALID sibling through `connect_cached_peer`, and the pinned
    /// address never keeps a connection. (Also green before round 22 —
    /// the identity gate already refused the different-id landing; the
    /// RED halves of the scenario are the refused-landing and
    /// fully-poisoned tests above.)
    #[tokio::test]
    async fn issue1112_mixed_cache_row_id_dial_reaches_the_valid_sibling() {
        const NOT_THE_SEED: [u8; 32] = [0xD3; 32];
        const PINS: [SeedPeerPin; 1] = [SeedPeerPin {
            addr: "198.18.0.3:5483",
            expected_peer_ids: &[&NOT_THE_SEED],
        }];
        let plane = "issue1112-r22-mixed";
        let (seed, joiner, seed_addr) = issue1112_sim_pair_with_joiner_cache(plane, 11_143).await;
        // A third node occupies the pinned address; the pin set there
        // excludes the seed's identity.
        let third = NetworkNode::new(
            NetworkConfig {
                bind_addr: Some(SocketAddr::from(([198, 18, 0, 3], 5483))),
                network_id: Some(plane.to_string()),
                bootstrap_nodes: Vec::new(),
                mdns_enabled: false,
                port_mapping_enabled: false,
                ..NetworkConfig::default()
            },
            None,
            None,
        )
        .await
        .unwrap();
        let pinned_addr: SocketAddr = "198.18.0.3:5483".parse().unwrap();
        let _pins = TestPinTableGuard::set(&PINS);
        // The mixed row: the pinned address the pins refuse for this
        // identity, then the identity's valid listener.
        let cache = joiner.bootstrap_cache.clone().expect("joiner cache");
        cache
            .add_from_connection(seed.peer_id(), vec![pinned_addr, seed_addr], None)
            .await;
        assert_eq!(
            cache
                .get_peer(&seed.peer_id())
                .await
                .expect("the mixed row exists")
                .preferred_addresses()
                .len(),
            2,
            "the row keeps both addresses"
        );

        let dial = joiner.connect_cached_peer(seed.peer_id()).await;
        assert_eq!(
            dial.expect("the valid sibling is reached"),
            seed_addr,
            "the mismatching sibling costs itself, never the valid address"
        );
        assert!(joiner.is_connected(&seed.peer_id()).await);
        assert!(
            !joiner.is_connected(&third.peer_id()).await,
            "the pinned address never keeps a connection"
        );

        joiner.try_shutdown().await.unwrap();
        seed.try_shutdown().await.unwrap();
        third.try_shutdown().await.unwrap();
    }

    /// Round 23 (Codex P2: inbound pin mismatches remained usable as
    /// coordinators): the accept gate refuses a rejected seed dialling
    /// back in — bounded entry recorded, connection closed BEFORE any
    /// cache write or admission (no PeerConnected), so ant-quic's
    /// coordinator selection cannot reuse the live connection as
    /// transport assistance. Runtime-RED before round 23: the inbound
    /// session stayed connected and no entry existed.
    #[tokio::test]
    async fn issue1112_inbound_mismatch_is_refused_at_accept() {
        const NOT_THE_SEED: [u8; 32] = [0xE1; 32];
        const PINS: [SeedPeerPin; 1] = [SeedPeerPin {
            addr: "198.18.0.2:5483",
            expected_peer_ids: &[&NOT_THE_SEED],
        }];
        let plane = "issue1112-r23-accept";
        let (seed, joiner, seed_addr) = issue1112_sim_pair(plane, 11_151).await;
        let mut events = joiner.subscribe();
        let _pins = TestPinTableGuard::set(&PINS);
        // The mismatched seed dials in; its own seam check runs on the
        // JOINER's (unpinned) address, so the dial itself succeeds.
        let joiner_addr = SocketAddr::from(([198, 18, 0, 1], 5483));
        seed.connect_addr(joiner_addr).await.unwrap();
        tokio::time::timeout(Duration::from_millis(5_000), async {
            loop {
                if !joiner.is_connected(&seed.peer_id()).await
                    && joiner.seed_pin_addr_rejected(seed_addr)
                {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the inbound mismatch is refused at accept: closed and recorded");
        while let Ok(event) = events.try_recv() {
            assert!(
                !matches!(
                    &event,
                    NetworkEvent::PeerConnected { peer_id, .. } if *peer_id == seed.peer_id().0
                ),
                "a refused inbound session must not emit PeerConnected"
            );
        }

        joiner.try_shutdown().await.unwrap();
        seed.try_shutdown().await.unwrap();
    }

    /// Round 23 (Codex P2: the cached dial's connected fast path
    /// bypassed pin enforcement): an EXISTING mismatched connection — an
    /// ant-quic-internal establishment or a pre-pin leftover — is refused
    /// and closed by the fast path, never reported as a cached-dial
    /// success the coordination plane can reuse. Runtime-RED before
    /// round 23: the fast path returned Ok(seed_addr) and left the
    /// connection live.
    #[tokio::test]
    async fn issue1112_cached_dial_fast_path_refuses_a_live_mismatched_session() {
        const NOT_THE_SEED: [u8; 32] = [0xE2; 32];
        const PINS: [SeedPeerPin; 1] = [SeedPeerPin {
            addr: "198.18.0.2:5483",
            expected_peer_ids: &[&NOT_THE_SEED],
        }];
        let plane = "issue1112-r23-fastpath";
        let (seed, joiner, seed_addr) = issue1112_sim_pair(plane, 11_152).await;
        // TOFU while the table is empty — the internal/pre-pin leftover.
        let seed_peer = joiner.connect_addr(seed_addr).await.unwrap();
        assert!(joiner.is_connected(&seed_peer).await);
        // The pins land; the cached dial touches the live mismatched
        // session through its connected fast path (no cache needed —
        // the fast path runs before the row lookup).
        let _pins = TestPinTableGuard::set(&PINS);
        let dial = joiner.connect_cached_peer(seed_peer).await;
        assert!(
            matches!(dial, Err(NetworkError::ConnectionFailed(_))),
            "the connected fast path refuses the pair the pins reject"
        );
        assert!(
            !joiner.is_connected(&seed_peer).await,
            "the mismatched connection is closed, not left as transport assistance"
        );
        assert!(
            joiner.seed_pin_addr_rejected(seed_addr),
            "the refusal records the bounded address backoff"
        );

        joiner.try_shutdown().await.unwrap();
        seed.try_shutdown().await.unwrap();
    }

    /// Round 8 (Codex P2: internal redials bypass rejection): pin
    /// eligibility is enforced against the LIVE connection set,
    /// independent of the backoff. A connection on a pinned address whose
    /// pin set excludes the identity — what an ant-quic-internal
    /// coordinator redial of a rejected seed produces, never passing
    /// x0x's seam — reads Suppressed with NO rejection entry at all, and
    /// still reads Suppressed after an entry EXPIRES. Runtime-RED before
    /// the timeless pair clause: after expiry (or with no entry) the
    /// connection read Admitted.
    #[tokio::test]
    async fn issue1112_internal_redial_after_backoff_still_refused() {
        const NOT_THE_SEED: [u8; 32] = [0xAC; 32];
        const PINS: [SeedPeerPin; 1] = [SeedPeerPin {
            addr: "198.18.0.2:5483",
            expected_peer_ids: &[&NOT_THE_SEED],
        }];
        let plane = "issue1112-r8-redial";
        let (seed, joiner, seed_addr) = issue1112_sim_pair(plane, 11_132).await;
        // TOFU connect with no pin table — the connection exists, exactly
        // like an internal redial would leave behind.
        let seed_peer = joiner.connect_addr(seed_addr).await.unwrap();
        joiner.plane_handle_hello(seed_peer, plane).await;
        assert_eq!(
            joiner.peer_admission(&seed_peer).await,
            PeerAdmission::Admitted
        );

        // Pins land: the existing connection now mismatches its address's
        // pin set. No rejection entry exists — the pair verdict alone
        // must refuse it.
        let _pins = TestPinTableGuard::set(&PINS);
        assert_eq!(
            joiner.peer_admission(&seed_peer).await,
            PeerAdmission::Suppressed,
            "pin eligibility is independent of the backoff entries"
        );

        // And after a recorded entry EXPIRES, the connection is still
        // refused — the pair verdict is timeless.
        *joiner
            .test_seed_pin_rejection_ttl
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Duration::from_millis(20));
        joiner.record_seed_pin_rejection(seed_addr, seed_peer.0, Some(999));
        assert_eq!(
            joiner.peer_admission(&seed_peer).await,
            PeerAdmission::Suppressed
        );
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(
            !joiner.seed_pin_addr_rejected(seed_addr),
            "the backoff window itself has expired"
        );
        assert_eq!(
            joiner.peer_admission(&seed_peer).await,
            PeerAdmission::Suppressed,
            "an expired entry must not re-admit a connection the pins refuse"
        );

        joiner.try_shutdown().await.unwrap();
        seed.try_shutdown().await.unwrap();
    }

    /// Round 8 (Codex P2: a missing generation blocked the whole
    /// identity): an entry whose generation evidence was lost (the
    /// mismatching connection closed before capture) stays
    /// ADDRESS-scoped — it refuses a session on its own address only,
    /// never the identity's valid session elsewhere. Runtime-RED before
    /// the address-scoped fallback: the `None` branch refused every live
    /// session of the identity for the whole window.
    #[tokio::test]
    async fn issue1112_missing_generation_stays_address_scoped() {
        let plane = "issue1112-r8-nogen";
        let (seed, joiner, seed_addr) = issue1112_sim_pair(plane, 11_133).await;
        let seed_peer = joiner.connect_addr(seed_addr).await.unwrap();
        joiner.plane_handle_hello(seed_peer, plane).await;
        let link = joiner.node.read().await.clone().expect("live link");
        let other_addr: SocketAddr = "198.51.100.99:5483".parse().unwrap();

        // A generation-less entry at ANOTHER address must not refuse this
        // session, sync or async.
        joiner.record_seed_pin_rejection(other_addr, seed_peer.0, None);
        assert!(
            joiner.guarded_send_policy_allows(&link, &seed_peer),
            "a generation-less entry at another address must not refuse this session"
        );
        assert!(
            !joiner.seed_pin_rejected_session(&seed_peer).await,
            "the identity check stays address-scoped too"
        );

        // On its own address it still refuses (the any-connection clause).
        joiner.record_seed_pin_rejection(seed_addr, seed_peer.0, None);
        assert!(
            joiner.seed_pin_rejected_session(&seed_peer).await,
            "a generation-less entry still refuses a session on its own address"
        );
        joiner.clear_seed_pin_rejection(seed_addr);

        joiner.try_shutdown().await.unwrap();
        seed.try_shutdown().await.unwrap();
    }

    /// Round 11 (Codex P2: queued frames can bypass pin rejection after
    /// disconnect, un-refused-session variant; reworked rounds 22-23): a
    /// session the pins mismatch but no seam or accept gate refused
    /// records NO rejection entry, so a frame it queues and drains after
    /// its close slipped past the recorded-entry clause. Rounds 22-23
    /// refuse such sessions on every OUTBOUND dial and INBOUND accept,
    /// so the session is created the way an ant-quic-internal
    /// coordinator dial would — a RAW transport dial beneath x0x's
    /// seams, ledgered by the always-on lifecycle watcher. The
    /// session-address ledger maps the frame's source generation to its
    /// address, and the timeless pair verdict refuses it — no manual
    /// rejection inserted. Runtime-RED before the ledger clause: the
    /// drained frame reached the gossip channels.
    #[tokio::test(flavor = "current_thread")]
    async fn issue1112_inbound_queued_frame_refused_without_a_recorded_entry() {
        const NOT_THE_SEED: [u8; 32] = [0xAF; 32];
        const PINS: [SeedPeerPin; 1] = [SeedPeerPin {
            addr: "198.18.0.2:5483",
            expected_peer_ids: &[&NOT_THE_SEED],
        }];
        let plane = "issue1112-r11-iddial";
        let (seed, joiner, seed_addr) = issue1112_sim_pair(plane, 11_135).await;
        let _pins = TestPinTableGuard::set(&PINS);
        // Round 23: inbound mismatches are refused at accept too, so the
        // no-entry session is created the way an ant-quic-INTERNAL
        // coordinator dial would — a RAW transport dial beneath x0x's
        // seams (`LinkNode::connect_addr`, exactly what the address seam
        // calls after its gates). The always-on lifecycle watcher — not a
        // dial seam, not the accept loop — leaves the ledger evidence; no
        // rejection entry exists anywhere.
        let joiner_peer = joiner.peer_id();
        let link = joiner.node.read().await.clone().expect("live link");
        link.connect_addr(seed_addr)
            .await
            .expect("raw transport dial beneath the seams");
        let seed_peer = seed.peer_id();
        let generation = tokio::time::timeout(Duration::from_millis(5_000), async {
            loop {
                if let Some(generation) = link.current_connection_generation(&seed_peer) {
                    if joiner.session_addr_for(&seed_peer, generation).is_some() {
                        return generation;
                    }
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the lifecycle watcher ledgered the raw session");

        // The peer queues a Bulk frame, then the connection closes.
        let seed_link = seed.node.read().await.clone().expect("live link");
        let mut frame = vec![saorsa_gossip_transport::GossipStreamType::Bulk.to_byte()];
        frame.extend_from_slice(b"queued before the close");
        seed_link.send(&joiner_peer, &frame).await.unwrap();
        let _ = link.disconnect(&seed_peer).await;

        // No rejection entry was ever recorded...
        assert!(joiner.live_seed_pin_rejections().is_empty());
        // ...but the frame's source session is ledgered, and the pair
        // verdict refuses it.
        assert_eq!(
            joiner.session_addr_for(&seed_peer, generation),
            Some(seed_addr),
            "the lifecycle watcher ledgered the raw session"
        );
        assert!(joiner.seed_pin_rejects_frame(&link, &seed_peer, generation));

        // End to end: nothing from the closed, pin-mismatched session
        // reaches the gossip channels.
        match tokio::time::timeout(Duration::from_millis(250), joiner.receive_message()).await {
            Err(_elapsed) => {}
            Ok(Ok((peer, stream_type, _))) => panic!(
                "queued frame from the pin-mismatched session reached the gossip plane ({stream_type:?} from {peer:?})"
            ),
            Ok(Err(e)) => panic!("gossip receive failed: {e}"),
        }

        joiner.try_shutdown().await.unwrap();
        seed.try_shutdown().await.unwrap();
    }

    /// Round 11 (Codex P2: ordinary gossip sends can bypass the check
    /// during connection replacement): the ordinary send path binds its
    /// bytes to the generation it examined — a send pinned to a
    /// superseded generation fails instead of silently riding the
    /// replacement connection the policy never checked. Runtime-RED
    /// before the binding (plain `send` rode whatever connection was
    /// current at write time).
    #[tokio::test]
    async fn issue1112_ordinary_send_binds_to_the_checked_generation() {
        let plane = "issue1112-r11-bind";
        let (seed, joiner, seed_addr) = issue1112_sim_pair(plane, 11_136).await;
        let seed_peer = joiner.connect_addr(seed_addr).await.unwrap();
        let link = joiner.node.read().await.clone().expect("live link");
        let first = link
            .current_connection_generation(&seed_peer)
            .expect("live generation");
        // A send pinned to the live generation rides it.
        link.send_on_generation(&seed_peer, first, &[0x00, 0x01])
            .await
            .unwrap();

        // Replacement: disconnect, then re-dial — a NEW generation.
        let _ = link.disconnect(&seed_peer).await;
        joiner.connect_addr(seed_addr).await.unwrap();
        let second = link
            .current_connection_generation(&seed_peer)
            .expect("replacement generation");
        assert_ne!(first, second, "the re-dial must be a new generation");

        assert!(
            link.send_on_generation(&seed_peer, first, &[0x00, 0x01])
                .await
                .is_err(),
            "a send bound to the superseded generation must not ride the replacement"
        );
        link.send_on_generation(&seed_peer, second, &[0x00, 0x01])
            .await
            .unwrap();

        joiner.try_shutdown().await.unwrap();
        seed.try_shutdown().await.unwrap();
    }

    /// Round 12 (Codex P2: reconnecting at the same address deleted the
    /// previous generation's evidence): a reconnect at the SAME address
    /// must not erase the earlier generation's ledger entry — frames
    /// queued on the old generation still drain after the reconnect, and
    /// their evidence is what refuses them. Runtime-RED before the fix:
    /// the same-address dedup clause removed the old entry on the new
    /// note.
    #[tokio::test(flavor = "current_thread")]
    async fn issue1112_same_address_reconnect_keeps_old_generation_evidence() {
        const NOT_THE_SEED: [u8; 32] = [0xB1; 32];
        const PINS: [SeedPeerPin; 1] = [SeedPeerPin {
            addr: "198.18.0.2:5483",
            expected_peer_ids: &[&NOT_THE_SEED],
        }];
        let plane = "issue1112-r12-reconnect";
        let (seed, joiner, seed_addr) = issue1112_sim_pair(plane, 11_137).await;
        let _pins = TestPinTableGuard::set(&PINS);
        // Rounds 22-23: outbound dials at the mismatching address are
        // refused at every seam and inbound ones at accept, so BOTH
        // generations are RAW transport dials beneath x0x's seams — the
        // ant-quic-internal reconnect model. From the joiner's ledger
        // view each session's remote address IS the pinned seed address:
        // a same-address reconnect, the round-12 scenario. The lifecycle
        // watcher leaves the ledger evidence for each generation.
        let seed_peer = seed.peer_id();
        let link = joiner.node.read().await.clone().expect("live link");
        link.connect_addr(seed_addr).await.expect("first raw dial");
        let first = tokio::time::timeout(Duration::from_millis(5_000), async {
            loop {
                if let Some(generation) = link.current_connection_generation(&seed_peer) {
                    if joiner.session_addr_for(&seed_peer, generation).is_some() {
                        return generation;
                    }
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the first raw session is ledgered");
        // A frame queues on the old generation, then the connection
        // closes and the peer RECONNECTS at the same address.
        let joiner_peer = joiner.peer_id();
        let seed_link = seed.node.read().await.clone().expect("live link");
        let mut frame = vec![saorsa_gossip_transport::GossipStreamType::Bulk.to_byte()];
        frame.extend_from_slice(b"queued on the old generation");
        seed_link.send(&joiner_peer, &frame).await.unwrap();
        let _ = link.disconnect(&seed_peer).await;
        link.connect_addr(seed_addr)
            .await
            .expect("reconnect raw dial");
        let second = tokio::time::timeout(Duration::from_millis(5_000), async {
            loop {
                if let Some(generation) = link.current_connection_generation(&seed_peer) {
                    if generation != first
                        && joiner.session_addr_for(&seed_peer, generation).is_some()
                    {
                        return generation;
                    }
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the replacement session is ledgered");
        assert_ne!(first, second);

        // Both generations keep their evidence at the shared address.
        assert_eq!(
            joiner.session_addr_for(&seed_peer, first),
            Some(seed_addr),
            "a reconnect at the same address must not erase the old generation's evidence"
        );
        assert_eq!(joiner.session_addr_for(&seed_peer, second), Some(seed_addr));
        // The OLD generation's queued frame is refused by the pair
        // verdict over its own evidence.
        assert!(joiner.seed_pin_rejects_frame(&link, &seed_peer, first));
        match tokio::time::timeout(Duration::from_millis(250), joiner.receive_message()).await {
            Err(_elapsed) => {}
            Ok(Ok((peer, stream_type, _))) => panic!(
                "queued frame from the replaced session reached the gossip plane ({stream_type:?} from {peer:?})"
            ),
            Ok(Err(e)) => panic!("gossip receive failed: {e}"),
        }

        joiner.try_shutdown().await.unwrap();
        seed.try_shutdown().await.unwrap();
    }

    /// Round 12-13 (Codex P2 + Claude: the `None`-generation fallback
    /// restored the unchecked send path, and the failure must keep the
    /// #380 error contract): with no live session at capture time, the
    /// ordinary send fails with the STRUCTURED PeerNotConnected —
    /// saorsa-gossip evicts on it (a plain error would only cool) —
    /// while the pins-empty path keeps the plain pre-#1112 send.
    #[tokio::test]
    async fn issue1112_ordinary_send_without_a_live_session_fails() {
        const NOT_THE_SEED: [u8; 32] = [0xB3; 32];
        const PINS: [SeedPeerPin; 1] = [SeedPeerPin {
            addr: "198.18.0.2:5483",
            expected_peer_ids: &[&NOT_THE_SEED],
        }];
        let plane = "issue1112-r12-nosession";
        let (seed, joiner, _seed_addr) = issue1112_sim_pair(plane, 11_138).await;
        // A plane-cleared peer with NO live connection: the hold branches
        // do not mask the send, so the missing session is the outcome.
        let peer = seed.peer_id();
        assert!(!joiner.is_connected(&peer).await);
        joiner.plane_handle_hello(peer, plane).await;

        // Pin era: the structured PeerNotConnected, never a plain error.
        let _pins = TestPinTableGuard::set(&PINS);
        let result = joiner
            .send_to_peer(
                ant_to_gossip_peer_id(&peer),
                saorsa_gossip_transport::GossipStreamType::Membership,
                bytes::Bytes::from_static(b"membership-frame"),
            )
            .await;
        let err = result.expect_err("a send with no live session must fail");
        let transport_error = err
            .downcast::<saorsa_gossip_transport::GossipTransportError>()
            .expect("the failure keeps the structured transport error");
        assert!(
            transport_error.is_peer_not_connected(),
            "PeerNotConnected carries the #380 eviction contract, got {transport_error:?}"
        );

        joiner.try_shutdown().await.unwrap();
        seed.try_shutdown().await.unwrap();
    }

    /// Rounds 13-14, reworked 23 Oct 2026 (Engineer ruling on Claude's
    /// review: the fail-closed rule must not swallow VALID seeds): with
    /// pins in force, a frame of unknown provenance is refused ONLY for
    /// a peer with a LIVE REJECTION entry — never on seed-address
    /// history alone. Known provenance (a ledgered generation, the
    /// current session) still decides by the pair verdict. Runtime-RED
    /// before the rework: a pin-matching seed's frames of an unobserved
    /// or evicted generation were refused by history alone.
    #[tokio::test]
    async fn issue1112_unknown_provenance_flows_without_a_live_rejection() {
        const NOT_THE_SEED: [u8; 32] = [0xB4; 32];
        const PINS: [SeedPeerPin; 1] = [SeedPeerPin {
            addr: "198.18.0.2:5483",
            expected_peer_ids: &[&NOT_THE_SEED],
        }];
        let pinned_addr: SocketAddr = "198.18.0.2:5483".parse().unwrap();
        let node = NetworkNode::new(test_network_config(), None, None)
            .await
            .unwrap();
        let link = node.node.read().await.clone().expect("live link");
        let implicated = test_ant_peer(0x9);
        let ordinary = test_ant_peer(0xA);

        // Pins empty: the guard is dormant for everyone.
        assert!(!node.seed_pin_rejects_frame(&link, &implicated, 42));

        let _pins = TestPinTableGuard::set(&PINS);
        // Ordinary peer, unknown provenance: outside the threat model.
        assert!(
            !node.seed_pin_rejects_frame(&link, &ordinary, 42),
            "a peer with no seed-address history keeps flowing under pins"
        );
        // A PIN-MATCHING seed (Claude review of bd831aa, risk 2): the
        // ledger records its sessions at the pinned address like anyone
        // else's, and BOTH its ledgered generations (pair verdict: Match)
        // and its unknown-provenance generations must keep flowing.
        let matching = NOT_THE_SEED;
        node.note_session_address(ant_quic::PeerId(matching), 7, pinned_addr);
        assert!(!node.seed_pin_rejects_frame(&link, &ant_quic::PeerId(matching), 7));
        assert!(
            !node.seed_pin_rejects_frame(&link, &ant_quic::PeerId(matching), 42),
            "a pin-matching seed's unknown-provenance frames keep flowing"
        );
        // Seed-address history ALONE (Engineer ruling, 23 Oct 2026) never
        // refuses unknown provenance — this is what keeps a PIN-MATCHING
        // seed's frames flowing when the ledger bounds evicted their
        // generation's row, and what keeps the mismatched identity out of
        // the receive path's fail-closed guesswork: provenance is decided
        // by KNOWN evidence (below) or a live rejection (further below),
        // never by history alone.
        node.note_session_address(implicated, 100, pinned_addr);
        assert!(
            !node.seed_pin_rejects_frame(&link, &implicated, 42),
            "seed-address history alone must not refuse unknown provenance"
        );
        // Evidence evicted by the per-peer bound: nine generations push
        // the first out (cap 8), and its unknown provenance flows too.
        for generation in 0..9u64 {
            node.note_session_address(implicated, generation, pinned_addr);
        }
        assert!(
            node.session_addr_for(&implicated, 0).is_none(),
            "the first generation's evidence was evicted by the bound"
        );
        assert!(!node.seed_pin_rejects_frame(&link, &implicated, 0));
        // A generation WITH evidence at the mismatching address: refused
        // by the pair verdict — known provenance still decides.
        assert!(node.seed_pin_rejects_frame(&link, &implicated, 8));
        // A LIVE REJECTION entry restores the fail-closed rule for
        // unknown generations: a seam refused this identity, so nothing
        // of unknown provenance may flow until the entry expires.
        node.record_seed_pin_rejection(pinned_addr, implicated.0, None);
        assert!(node.seed_pin_rejects_frame(&link, &implicated, 42));
        node.clear_seed_pin_rejection(pinned_addr);
        assert!(!node.seed_pin_rejects_frame(&link, &implicated, 42));
        // History alone also never triggers the any-connection scan.
        assert!(
            !node.seed_pin_rejected_session(&implicated).await,
            "the connection scan needs a live rejection, not history"
        );

        node.try_shutdown().await.unwrap();
    }

    /// Round 16 (Codex P2: ledger expiry was not enforced on reads): a
    /// peer's KNOWN source-session evidence stops refusing its frames
    /// once it passes [`SESSION_ADDR_LEDGER_TTL`] — the reads enforce
    /// the bound even when no later write pruned the entries.
    #[tokio::test]
    async fn issue1112_idle_peer_evidence_expires_on_read() {
        const NOT_THE_SEED: [u8; 32] = [0xB6; 32];
        const PINS: [SeedPeerPin; 1] = [SeedPeerPin {
            addr: "198.18.0.2:5483",
            expected_peer_ids: &[&NOT_THE_SEED],
        }];
        let pinned_addr: SocketAddr = "198.18.0.2:5483".parse().unwrap();
        let node = NetworkNode::new(test_network_config(), None, None)
            .await
            .unwrap();
        let link = node.node.read().await.clone().expect("live link");
        let peer = test_ant_peer(0xC);
        let _pins = TestPinTableGuard::set(&PINS);

        // Fresh evidence: the frame's OWN generation is ledgered at the
        // pinned address, and the pair verdict refuses it.
        node.note_session_address(peer, 1, pinned_addr);
        assert!(node.seed_pin_rejects_frame(&link, &peer, 1));

        // Age every entry past the TTL (as an idle period would).
        {
            let past = Instant::now() - SESSION_ADDR_LEDGER_TTL - Duration::from_secs(1);
            let mut ledger = node
                .session_addr_ledger
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            for entries in ledger.values_mut() {
                for (_, _, at) in entries.iter_mut() {
                    *at = past;
                }
            }
        }
        // The reads enforce the bound: the known evidence is gone, so
        // the frame's provenance is unknown — and unknown provenance
        // alone never refuses.
        assert!(node.session_addr_for(&peer, 1).is_none());
        assert!(!node.seed_pin_rejects_frame(&link, &peer, 1));

        node.try_shutdown().await.unwrap();
    }

    /// Round 14 (Codex P2: a delayed watcher event across DIFFERENT
    /// addresses): the watcher only ledgers while the event's generation
    /// is still current, so a late event can never mis-attribute the
    /// replacement connection's address to the old generation. The old
    /// generation keeps its own evidence and its queued frames stay
    /// refused; the peer's frames of generations with NO evidence ride
    /// the CURRENT session clause (an unpinned address admits — the pins
    /// govern pinned addresses only), and unknown provenance never
    /// refuses without a live rejection (23 Oct 2026 ruling).
    #[tokio::test]
    async fn issue1112_late_lifecycle_event_across_addresses_keeps_evidence_true() {
        const NOT_THE_SEED: [u8; 32] = [0xB5; 32];
        const PINS: [SeedPeerPin; 1] = [SeedPeerPin {
            addr: "198.18.0.2:5483",
            expected_peer_ids: &[&NOT_THE_SEED],
        }];
        let pinned_addr: SocketAddr = "198.18.0.2:5483".parse().unwrap();
        let node = NetworkNode::new(test_network_config(), None, None)
            .await
            .unwrap();
        let link = node.node.read().await.clone().expect("live link");
        let peer = test_ant_peer(0xB);
        let _pins = TestPinTableGuard::set(&PINS);

        // Generation 1 lived on the pinned address (observed by a seam).
        node.note_session_address(peer, 1, pinned_addr);
        // The pinned generation's frames stay refused by their own
        // evidence — a late watcher event cannot rewrite it.
        assert!(node.seed_pin_rejects_frame(&link, &peer, 1));
        // Another generation of the same peer, no evidence for it:
        // history alone never refuses (Engineer ruling, 23 Oct 2026) —
        // its live traffic flows via the current-session clause, and a
        // generation the ledger never observed is not guessed at.
        assert!(
            !node.seed_pin_rejects_frame(&link, &peer, 2),
            "unknown provenance without a live rejection keeps flowing"
        );

        node.try_shutdown().await.unwrap();
    }

    /// Round 12 (Codex P2 + Claude: the session ledger grows without a
    /// global bound): writes are no-ops while the pin table is empty
    /// (production pays nothing today), each peer keeps at most 8
    /// generations, and the identity count never exceeds the global cap.
    #[test]
    fn issue1112_session_ledger_is_bounded_and_dormant_without_pins() {
        let addr: SocketAddr = "198.51.100.7:5483".parse().unwrap();
        let ledger = Arc::new(Mutex::new(SessionAddrLedger::new()));
        // No pin table: writes no-op.
        note_session_address_in(&ledger, test_ant_peer(1), 1, addr);
        assert!(
            ledger
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .is_empty(),
            "ledger writes are dormant while nothing is pinned"
        );

        const NOT_IT: [u8; 32] = [0xB2; 32];
        const PINS: [SeedPeerPin; 1] = [SeedPeerPin {
            addr: "198.51.100.7:5483",
            expected_peer_ids: &[&NOT_IT],
        }];
        let _pins = TestPinTableGuard::set(&PINS);
        // Per-peer generation cap (checked before the global loop can
        // evict this peer as oldest-touched).
        for generation in 0..20u64 {
            note_session_address_in(&ledger, test_ant_peer(1), generation, addr);
        }
        assert!(
            ledger
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .get(&test_ant_peer(1))
                .is_some_and(|entries| entries.len() <= 8),
            "each peer keeps at most a few generations"
        );
        // Global identity cap.
        let distinct = |n: u32| {
            let mut id = [0u8; 32];
            id[0..4].copy_from_slice(&n.to_le_bytes());
            ant_quic::PeerId(id)
        };
        for n in 0..(SESSION_ADDR_LEDGER_MAX_PEERS as u32 + 64) {
            note_session_address_in(&ledger, distinct(n), 1, addr);
        }
        let ledger = ledger
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        assert!(
            ledger.len() <= SESSION_ADDR_LEDGER_MAX_PEERS,
            "the identity count stays inside the global cap"
        );
    }

    /// Round 10 (Codex P2: queued frames bypass rejection after
    /// disconnect): a gossip frame queued by the peer BEFORE the refusal
    /// closes the connection drains AFTER the close — when the
    /// CURRENT-session lookup answers nothing — and must still be
    /// refused, by its SOURCE generation, which outlives the connection.
    /// Runtime-RED before the frame-generation term: the pump's guard
    /// consulted only the current session, so the drained frame reached
    /// the gossip channels.
    #[tokio::test(flavor = "current_thread")]
    async fn issue1112_queued_frames_from_a_rejected_session_drain_refused() {
        let plane = "issue1112-r10-drain";
        let (seed, joiner, seed_addr) = issue1112_sim_pair(plane, 11_134).await;
        let seed_peer = joiner.connect_addr(seed_addr).await.unwrap();
        let joiner_peer = joiner.peer_id();
        let link = joiner.node.read().await.clone().expect("live link");
        let generation = link
            .current_connection_generation(&seed_peer)
            .expect("live generation");

        // The peer queues a Bulk gossip frame (no await yet: the receiver
        // task cannot run before the test yields).
        let seed_link = seed.node.read().await.clone().expect("live link");
        let mut frame = vec![saorsa_gossip_transport::GossipStreamType::Bulk.to_byte()];
        frame.extend_from_slice(b"queued before the refusal");
        seed_link.send(&joiner_peer, &frame).await.unwrap();

        // The seam refusal: record the entry naming the live session's
        // generation, then close the connection. The queued frame stays
        // queued; the receiver task runs during the awaits below.
        joiner.record_seed_pin_rejection(seed_addr, seed_peer.0, Some(generation));
        let _ = link.disconnect(&seed_peer).await;

        // The current-session truth is gone — that is exactly the window
        // the drained frame rides in — but the frame's source generation
        // is still refused.
        assert!(
            !joiner.seed_pin_rejected_session(&seed_peer).await,
            "the current-session check alone cannot see the closed session"
        );
        assert!(
            joiner.seed_pin_rejects_frame(&link, &seed_peer, generation),
            "the frame's source generation is still refused"
        );

        // End to end: nothing from the rejected session reaches the
        // gossip channels.
        match tokio::time::timeout(Duration::from_millis(250), joiner.receive_message()).await {
            Err(_elapsed) => {}
            Ok(Ok((peer, stream_type, _))) => panic!(
                "queued frame from the rejected session reached the gossip plane ({stream_type:?} from {peer:?})"
            ),
            Ok(Err(e)) => panic!("gossip receive failed: {e}"),
        }

        joiner.try_shutdown().await.unwrap();
        seed.try_shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn test_network_stats_default() {
        let stats = NetworkStats::default();
        assert_eq!(stats.total_connections, 0);
        assert_eq!(stats.active_connections, 0);
        assert_eq!(stats.bytes_sent, 0);
        assert_eq!(stats.bytes_received, 0);
        assert_eq!(stats.peer_count, 0);
    }
}

/// Explicit test-only network config (#417/#337): loopback bind, no
/// seeds, discovery/port-mapping off. Still a real socket constructor.
#[cfg(test)]
fn test_network_config() -> NetworkConfig {
    NetworkConfig {
        bind_addr: Some("127.0.0.1:0".parse().expect("loopback addr literal")),
        bootstrap_nodes: Vec::new(),
        mdns_enabled: false,
        port_mapping_enabled: false,
        ..NetworkConfig::default()
    }
}

#[tokio::test]
async fn test_network_node_subscribe_events() {
    let config = test_network_config();
    let node = NetworkNode::new(config, None, None).await.unwrap();

    // Subscribe to events
    let mut receiver = node.subscribe();

    // Emit an event
    let event = NetworkEvent::PeerConnected {
        peer_id: [1; 32],
        address: "127.0.0.1:9000".parse().unwrap(),
    };
    node.emit_event(event);

    // Receive the event
    let received = receiver.recv().await;
    assert!(received.is_ok());

    match received.unwrap() {
        NetworkEvent::PeerConnected { peer_id, address } => {
            assert_eq!(peer_id, [1; 32]);
            assert_eq!(address, "127.0.0.1:9000".parse().unwrap());
        }
        _ => panic!("Expected PeerConnected event"),
    }
}

#[tokio::test]
async fn test_network_node_multiple_subscribers() {
    let config = test_network_config();
    let node = NetworkNode::new(config, None, None).await.unwrap();

    // Multiple subscribers
    let mut rx1 = node.subscribe();
    let mut rx2 = node.subscribe();

    // Emit event
    let event = NetworkEvent::NatTypeDetected {
        nat_type: "Full Cone".to_string(),
    };
    node.emit_event(event);

    // Both should receive
    assert!(rx1.recv().await.is_ok());
    assert!(rx2.recv().await.is_ok());
}

/// The endpoint must own exactly one bootstrap cache and honor the
/// per-instance directory plumbed through the cache config. Before this,
/// the endpoint silently opened a *second* cache in a host-shared
/// directory (`$TMPDIR/ant-quic-cache`), so instances on one host (e.g.
/// prod and testnet daemons on a VPS) could pollute each other's peer
/// planes and the endpoint's reconnection data diverged from x0x's.
#[tokio::test]
async fn network_node_uses_plumbed_per_instance_cache() {
    let dir = tempfile::tempdir().unwrap();
    let cache_dir = dir.path().join("peers");
    let cache_config = ant_quic::BootstrapCacheConfig::builder()
        .cache_dir(&cache_dir)
        .min_peers_to_save(1)
        .build();
    let config = NetworkConfig {
        bind_addr: Some("127.0.0.1:0".parse().unwrap()),
        bootstrap_nodes: Vec::new(),
        mdns_enabled: false,
        ..NetworkConfig::default()
    };
    let node = NetworkNode::new(config, Some(cache_config), None)
        .await
        .unwrap();

    let cache = node
        .bootstrap_cache()
        .expect("endpoint cache must be shared with x0x");
    cache
        .add_seed(
            ant_quic::PeerId([9u8; 32]),
            vec!["127.0.0.1:9000".parse().unwrap()],
        )
        .await;
    cache.save().await.unwrap();

    assert!(
        cache_dir.join("bootstrap_cache.json").exists(),
        "endpoint cache must persist to the per-instance dir x0x configured"
    );
}

/// `persist(false)` (the daemon's `--disable-peer-cache`) must leave zero
/// disk state: nothing loaded from previous runs, nothing written — this
/// is what guarantees hermetic test harnesses and local-only setups.
#[tokio::test]
async fn network_node_in_memory_cache_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let cache_dir = dir.path().join("peers");
    let cache_config = ant_quic::BootstrapCacheConfig::builder()
        .cache_dir(&cache_dir)
        .min_peers_to_save(1)
        .persist(false)
        .build();
    let config = NetworkConfig {
        bind_addr: Some("127.0.0.1:0".parse().unwrap()),
        bootstrap_nodes: Vec::new(),
        mdns_enabled: false,
        ..NetworkConfig::default()
    };
    let node = NetworkNode::new(config, Some(cache_config), None)
        .await
        .unwrap();

    let cache = node
        .bootstrap_cache()
        .expect("in-memory cache still usable");
    cache
        .add_seed(
            ant_quic::PeerId([9u8; 32]),
            vec!["127.0.0.1:9000".parse().unwrap()],
        )
        .await;
    cache.save().await.unwrap();

    assert!(
        !cache_dir.exists(),
        "in-memory cache must not create any disk state"
    );
    assert_eq!(cache.peer_count().await, 1, "runtime behaviour unchanged");
}

/// Test that connections between local nodes are bidirectionally visible.
///
/// This reproduces the "phantom connection" bug where `connect_addr()` succeeds
/// on the initiator side but the acceptor never registers the connection,
/// resulting in asymmetric peer counts.
///
/// This test creates nodes with ephemeral ports and attempts to form a full mesh.
/// Due to dual-stack socket complexities on some platforms, not all connections
/// may succeed — but any connection that does succeed MUST be bidirectional.
///
/// Background: ant-quic phantom-connection investigation (git history:
/// .planning/ant-quic-phantom-connections.md).
#[ignore = "timing-sensitive mesh test — run manually with: cargo test test_mesh -- --ignored --nocapture"]
#[tokio::test]
async fn test_mesh_connections_are_bidirectional() {
    const NODE_COUNT: usize = 4;
    const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

    // Create nodes with ephemeral ports (port 0) to avoid conflicts
    let mut nodes = Vec::with_capacity(NODE_COUNT);
    let mut addrs = Vec::with_capacity(NODE_COUNT);

    for _ in 0..NODE_COUNT {
        let config = NetworkConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            bootstrap_nodes: Vec::new(),
            max_connections: 100,
            connection_timeout: CONNECT_TIMEOUT,
            stats_interval: std::time::Duration::from_secs(60),
            pinned_bootstrap_peers: std::collections::HashSet::new(),
            inbound_allowlist: std::collections::HashSet::new(),
            max_peers_per_ip: 3,
            port_mapping_enabled: true,
            mdns_enabled: true,
            peer_relay: PeerRelayConfig::default(),
            network_id: None,
            require_plane_hello: false,
            observed_prefix_enabled: false,
            relay_service_enabled: true,
            max_upload_mbps: None,
            relay_forward_mode: default_relay_forward_mode(),
            auto_migrate: default_auto_migrate(),
            standby_relay_failover: default_standby_relay_failover(),
            nat64_synthesis: default_nat64_synthesis(),
            keep_alive_policy: default_keep_alive_policy(),
            force_advertise_public: false,
        };

        let node = NetworkNode::new(config, None, None).await.unwrap();
        nodes.push(node);
    }

    // Collect bound addresses — force IPv4 loopback since bound_addr() may
    // return [::]:port on dual-stack systems even when we bound to 127.0.0.1.
    for node in &nodes {
        let bound = node
            .bound_addr()
            .await
            .expect("node must have a bound address");
        let addr: SocketAddr = format!("127.0.0.1:{}", bound.port()).parse().unwrap();
        addrs.push(addr);
    }

    // Each node connects to all others in parallel (simulating bootstrap)
    let mut handles = Vec::new();
    for (i, node) in nodes.iter().enumerate() {
        for (j, target_addr) in addrs.iter().enumerate() {
            if i == j {
                continue;
            }
            let node = node.clone();
            let addr = *target_addr;
            handles.push(tokio::spawn(async move {
                let result = tokio::time::timeout(CONNECT_TIMEOUT, node.connect_addr(addr)).await;
                (i, j, result)
            }));
        }
    }

    // Wait for all connections — track successes and failures
    let mut successful_connections = 0u32;
    for handle in handles {
        let (from, to, result) = handle.await.unwrap();
        match result {
            Ok(Ok(_)) => {
                successful_connections += 1;
            }
            Ok(Err(e)) => {
                eprintln!("Connection {}->{} failed: {}", from, to, e);
            }
            Err(_) => {
                eprintln!("Connection {}->{} timed out", from, to);
            }
        }
    }

    // Allow connections to stabilize
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;

    // Log connection counts
    for (i, node) in nodes.iter().enumerate() {
        let count = node.connection_count().await;
        eprintln!("Node {} ({}) has {} peers", i, addrs[i], count);
    }

    // BIDIRECTIONALITY CHECK (the core assertion):
    // For every pair (A, B), if A sees B as connected then B MUST also see A.
    // A phantom connection bug would break this symmetry.
    for i in 0..NODE_COUNT {
        let peers_i = nodes[i].connected_peers().await;
        for j in 0..NODE_COUNT {
            if i == j {
                continue;
            }
            let j_peer_id = nodes[j].peer_id();
            let i_sees_j = peers_i.contains(&j_peer_id);
            if i_sees_j {
                let peers_j = nodes[j].connected_peers().await;
                let i_peer_id = nodes[i].peer_id();
                let j_sees_i = peers_j.contains(&i_peer_id);
                assert!(
                    j_sees_i,
                    "Phantom connection: node {} sees node {} but node {} does not see node {} back",
                    i, j, j, i
                );
            }
        }
    }

    // Require at least some connections succeeded (otherwise the test is vacuous)
    assert!(
        successful_connections > 0,
        "No connections succeeded at all — this indicates a transport/binding issue, not a phantom connection bug"
    );
}
/// A message transmitted through the x0x network.
///
/// Messages are the basic unit of communication in the x0x gossip network.
/// Each message includes a unique ID, sender information, topic, payload,
/// timestamp, and sequence number for ordering.
///
/// # Examples
///
/// ```no_run
/// use x0x::network::Message;
///
/// let message = Message::new(
///     [1; 32],  // sender peer_id
///     "chat".to_string(),
///     b"Hello, world!".to_vec(),
/// ).expect("Failed to create message");
///
/// assert_eq!(message.topic, "chat");
/// assert_eq!(message.payload, b"Hello, world!".to_vec());
/// ```
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Message {
    /// Unique message identifier (BLAKE3 hash of content).
    pub id: [u8; 32],

    /// Sender's peer ID.
    pub sender: [u8; 32],

    /// Topic for gossip pub/sub routing.
    pub topic: String,

    /// Binary message payload.
    pub payload: Vec<u8>,

    /// Unix timestamp in seconds when message was created.
    pub timestamp: u64,

    /// Sequence number for total ordering of messages from a sender.
    pub sequence: u64,
}

impl Message {
    /// Create a new message with automatic timestamp and ID generation.
    ///
    /// # Arguments
    ///
    /// * `sender` - The peer ID of the message sender.
    /// * `topic` - The topic string for routing.
    /// * `payload` - The message payload bytes.
    ///
    /// # Returns
    ///
    /// A new Message with generated ID and timestamp.
    ///
    /// # Errors
    ///
    /// Returns `NetworkError` if timestamp generation fails.
    pub fn new(sender: [u8; 32], topic: String, payload: Vec<u8>) -> NetworkResult<Self> {
        let timestamp = current_timestamp()?;
        let id = generate_message_id(&sender, &topic, &payload, timestamp);

        Ok(Self {
            id,
            sender,
            topic,
            payload,
            timestamp,
            sequence: 0,
        })
    }

    /// Create a message with an explicit sequence number.
    ///
    /// # Arguments
    ///
    /// * `sender` - The peer ID of the message sender.
    /// * `topic` - The topic string for routing.
    /// * `payload` - The message payload bytes.
    /// * `sequence` - The sequence number for ordering.
    ///
    /// # Returns
    ///
    /// A new Message with generated ID and timestamp.
    ///
    /// # Errors
    ///
    /// Returns `NetworkError` if timestamp generation fails.
    pub fn with_sequence(
        sender: [u8; 32],
        topic: String,
        payload: Vec<u8>,
        sequence: u64,
    ) -> NetworkResult<Self> {
        let mut msg = Self::new(sender, topic, payload)?;
        msg.sequence = sequence;
        Ok(msg)
    }

    /// Serialize message to JSON format.
    ///
    /// # Returns
    ///
    /// JSON-encoded message bytes.
    ///
    /// # Errors
    ///
    /// Returns `NetworkError` if JSON serialization fails.
    pub fn to_json(&self) -> NetworkResult<Vec<u8>> {
        serde_json::to_vec(self)
            .map_err(|e| NetworkError::SerializationError(format!("JSON encode failed: {}", e)))
    }

    /// Deserialize message from JSON format.
    ///
    /// # Arguments
    ///
    /// * `data` - JSON-encoded message bytes.
    ///
    /// # Returns
    ///
    /// Deserialized Message.
    ///
    /// # Errors
    ///
    /// Returns `NetworkError` if JSON deserialization fails.
    pub fn from_json(data: &[u8]) -> NetworkResult<Self> {
        serde_json::from_slice(data)
            .map_err(|e| NetworkError::SerializationError(format!("JSON decode failed: {}", e)))
    }

    /// Serialize message to binary format (bincode).
    ///
    /// # Returns
    ///
    /// Binary-encoded message bytes.
    ///
    /// # Errors
    ///
    /// Returns `NetworkError` if binary serialization fails.
    pub fn to_binary(&self) -> NetworkResult<Vec<u8>> {
        bincode::serialize(self)
            .map_err(|e| NetworkError::SerializationError(format!("Binary encode failed: {}", e)))
    }

    /// Deserialize message from binary format (bincode).
    ///
    /// # Arguments
    ///
    /// * `data` - Binary-encoded message bytes.
    ///
    /// # Returns
    ///
    /// Deserialized Message.
    ///
    /// # Errors
    ///
    /// Returns `NetworkError` if binary deserialization fails.
    pub fn from_binary(data: &[u8]) -> NetworkResult<Self> {
        use bincode::Options;
        bincode::options()
            .with_fixint_encoding()
            .with_limit(MAX_MESSAGE_DESERIALIZE_SIZE)
            .allow_trailing_bytes()
            .deserialize(data)
            .map_err(|e| NetworkError::SerializationError(format!("Binary decode failed: {}", e)))
    }

    /// Get the size of this message when serialized to binary.
    ///
    /// # Returns
    ///
    /// The binary size in bytes.
    pub fn binary_size(&self) -> NetworkResult<usize> {
        self.to_binary().map(|b| b.len())
    }

    /// Get the size of this message when serialized to JSON.
    ///
    /// # Returns
    ///
    /// The JSON size in bytes.
    pub fn json_size(&self) -> NetworkResult<usize> {
        self.to_json().map(|j| j.len())
    }
}

/// Get the current Unix timestamp in seconds.
///
/// # Returns
///
/// Current Unix timestamp.
///
/// # Errors
///
/// Returns `NetworkError` if system time is before UNIX_EPOCH.
fn current_timestamp() -> NetworkResult<u64> {
    use std::time::{SystemTime, UNIX_EPOCH};

    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| NetworkError::TimestampError("System time before UNIX_EPOCH".to_string()))
}

/// Generate a unique message ID using BLAKE3 hash.
///
/// The ID is a deterministic hash of sender, topic, payload, and timestamp.
///
/// # Arguments
///
/// * `sender` - The sender's peer ID.
/// * `topic` - The message topic.
/// * `payload` - The message payload.
/// * `timestamp` - The message timestamp.
///
/// # Returns
///
/// A 32-byte BLAKE3 hash as the message ID.
fn generate_message_id(sender: &[u8; 32], topic: &str, payload: &[u8], timestamp: u64) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(sender);
    hasher.update(topic.as_bytes());
    hasher.update(payload);
    hasher.update(&timestamp.to_le_bytes());
    let hash = hasher.finalize();
    *hash.as_bytes()
}

#[cfg(test)]
mod pressure_tests {
    use super::*;

    #[test]
    fn warn_forward_channel_pressure_thresholds_match_existing_warn_behavior() {
        assert!(!channel_pressure_exceeds_half(5_000, 10_000));
        assert!(channel_pressure_exceeds_half(4_999, 10_000));
        assert!(!channel_pressure_exceeds_warn_threshold(2_000, 10_000));
        assert!(channel_pressure_exceeds_warn_threshold(1_999, 10_000));
    }

    #[test]
    fn warn_forward_channel_pressure_info_limiter_emits_first_and_rate_limits() {
        let limiter = ChannelPressureInfoLimiter::default();
        let key = channel_pressure_key("recv_pubsub_tx", Some(GossipStreamType::PubSub));
        let start = Instant::now();

        assert!(limiter.should_emit(key, start, CHANNEL_PRESSURE_INFO_INTERVAL));
        assert!(!limiter.should_emit(
            key,
            start + Duration::from_secs(1),
            CHANNEL_PRESSURE_INFO_INTERVAL
        ));
        assert!(limiter.should_emit(
            key,
            start + CHANNEL_PRESSURE_INFO_INTERVAL + Duration::from_millis(1),
            CHANNEL_PRESSURE_INFO_INTERVAL
        ));
    }

    #[test]
    fn warn_forward_channel_pressure_info_limiter_is_per_channel_stream() {
        let limiter = ChannelPressureInfoLimiter::default();
        let pubsub = channel_pressure_key("recv_pubsub_tx", Some(GossipStreamType::PubSub));
        let bulk = channel_pressure_key("recv_bulk_tx", Some(GossipStreamType::Bulk));
        let start = Instant::now();

        assert!(limiter.should_emit(pubsub, start, CHANNEL_PRESSURE_INFO_INTERVAL));
        assert!(limiter.should_emit(bulk, start, CHANNEL_PRESSURE_INFO_INTERVAL));
        assert!(!limiter.should_emit(
            pubsub,
            start + Duration::from_secs(1),
            CHANNEL_PRESSURE_INFO_INTERVAL
        ));
    }

    #[tokio::test]
    async fn recv_pump_pubsub_full_drops_instead_of_blocking() {
        let (tx, _rx) = mpsc::channel(1);
        let diagnostics = RecvPumpDiagnostics::new();
        let peer = ant_quic::PeerId([7; 32]);

        let first = forward_gossip_payload(
            &tx,
            peer,
            GossipStreamType::PubSub,
            Bytes::from_static(b"one"),
            None,
            "recv_pubsub_tx",
            &diagnostics,
            None,
        )
        .await
        .unwrap();
        let second = forward_gossip_payload(
            &tx,
            peer,
            GossipStreamType::PubSub,
            Bytes::from_static(b"two"),
            None,
            "recv_pubsub_tx",
            &diagnostics,
            None,
        )
        .await
        .unwrap();

        assert_eq!(first, ForwardGossipOutcome::Enqueued);
        assert_eq!(second, ForwardGossipOutcome::DroppedFull);

        let snapshot = diagnostics.snapshot();
        assert_eq!(snapshot.pubsub.produced_total, 2);
        assert_eq!(snapshot.pubsub.enqueued_total, 1);
        assert_eq!(snapshot.pubsub.dropped_full, 1);
        let peer_snapshot = snapshot.per_peer.get(&hex::encode(peer.0)).unwrap();
        assert_eq!(peer_snapshot.pubsub_produced, 2);
        assert_eq!(peer_snapshot.pubsub_dropped_full, 1);
    }

    #[tokio::test]
    async fn recv_pump_membership_full_sheds_instead_of_blocking() {
        // ADR 0009 §2: Membership and Bulk keep blocking sends. Lock that
        // policy in: a full Membership channel must not return DroppedFull;
        // it must await for capacity. We assert the await side by timing out
        // a second send while the first occupies the only slot.
        let (tx, mut rx) = mpsc::channel(1);
        let diagnostics = RecvPumpDiagnostics::new();
        let peer = ant_quic::PeerId([9; 32]);

        let first = forward_gossip_payload(
            &tx,
            peer,
            GossipStreamType::Membership,
            Bytes::from_static(b"first"),
            None,
            "recv_membership_tx",
            &diagnostics,
            None,
        )
        .await
        .unwrap();
        assert_eq!(first, ForwardGossipOutcome::Enqueued);

        let pending = forward_gossip_payload(
            &tx,
            peer,
            GossipStreamType::Membership,
            Bytes::from_static(b"second"),
            None,
            "recv_membership_tx",
            &diagnostics,
            None,
        );
        // ADR 0033 (amends ADR 0009 §2): the receive pump must NEVER await a
        // full class channel — the old await here head-of-line stalled every
        // transport consumer (#378). A full membership channel sheds with a
        // visible counter; SWIM retransmission recovers the frame.
        let outcome = tokio::time::timeout(std::time::Duration::from_millis(100), pending)
            .await
            .expect("Membership forward must return immediately (ADR 0033)")
            .expect("channel open");
        assert_eq!(outcome, ForwardGossipOutcome::DroppedFull);
        rx.recv().await.expect("first message");
        let snapshot = diagnostics.snapshot();
        assert_eq!(snapshot.membership.produced_total, 2);
        assert_eq!(snapshot.membership.enqueued_total, 1);
        assert_eq!(
            snapshot.membership.dropped_full, 1,
            "shed must be visible in dropped_full (ADR 0033)"
        );
    }

    #[tokio::test]
    async fn recv_pump_bulk_full_sheds_instead_of_blocking() {
        // ADR 0033 (amends ADR 0009 §2): Bulk follows Membership policy —
        // shed with a counter, never stall the pump.
        let (tx, mut rx) = mpsc::channel(1);
        let diagnostics = RecvPumpDiagnostics::new();
        let peer = ant_quic::PeerId([10; 32]);

        forward_gossip_payload(
            &tx,
            peer,
            GossipStreamType::Bulk,
            Bytes::from_static(b"first"),
            None,
            "recv_bulk_tx",
            &diagnostics,
            None,
        )
        .await
        .unwrap();

        let pending = forward_gossip_payload(
            &tx,
            peer,
            GossipStreamType::Bulk,
            Bytes::from_static(b"second"),
            None,
            "recv_bulk_tx",
            &diagnostics,
            None,
        );
        let outcome = tokio::time::timeout(std::time::Duration::from_millis(100), pending)
            .await
            .expect("Bulk forward must return immediately (ADR 0033)")
            .expect("channel open");
        assert_eq!(outcome, ForwardGossipOutcome::DroppedFull);
        rx.recv().await.expect("first message");
        let snapshot = diagnostics.snapshot();
        assert_eq!(snapshot.bulk.dropped_full, 1);
    }

    /// ADR 0033: the DM spill forwarder absorbs bounded-channel backpressure
    /// on its own task — enqueue never blocks the caller — and delivers once
    /// the consumer drains (lossless below the byte cap).
    #[tokio::test]
    async fn dm_spill_forwarder_never_blocks_and_is_lossless_below_cap() {
        let (out_tx, mut out_rx) = mpsc::channel::<(AntPeerId, Bytes)>(1);
        let spill = DmSpillForwarder::spawn(out_tx, "test_direct", 1024 * 1024);
        let peer = ant_quic::PeerId([7u8; 32]);
        for i in 0u8..3 {
            let start = std::time::Instant::now();
            assert!(spill.forward((peer, Bytes::from(vec![i; 16])), 16));
            assert!(
                start.elapsed() < std::time::Duration::from_millis(50),
                "forward() must not block on consumer capacity"
            );
        }
        for i in 0u8..3 {
            let (_, payload) =
                tokio::time::timeout(std::time::Duration::from_secs(2), out_rx.recv())
                    .await
                    .expect("spill task must deliver")
                    .expect("channel open");
            assert_eq!(payload[0], i);
        }
    }

    /// ADR 0033: beyond the byte cap the incoming message is dropped (counted)
    /// instead of growing the queue without bound — a wedged consumer must not
    /// become an OOM.
    #[tokio::test]
    async fn dm_spill_forwarder_drops_over_byte_cap() {
        let (out_tx, _out_rx) = mpsc::channel::<(AntPeerId, Bytes)>(1);
        let spill = DmSpillForwarder::spawn(out_tx, "test_cap", 32);
        let peer = ant_quic::PeerId([9u8; 32]);
        assert!(spill.forward((peer, Bytes::from(vec![0u8; 24])), 24));
        assert!(spill.forward((peer, Bytes::from(vec![1u8; 24])), 24));
        assert_eq!(
            spill
                .dropped_over_cap
                .load(std::sync::atomic::Ordering::Relaxed),
            1,
            "over-cap drop must be counted"
        );
    }

    #[tokio::test]
    async fn recv_pump_pubsub_sheds_control_under_near_full_but_preserves_eager() {
        // ADR 0013: when the PubSub channel is near-full (>90%, available < max/10), recoverable
        // control frames (IHAVE/IWANT/AntiEntropy) are shed so the last slots
        // stay available for data (EAGER). EAGER is never silently shed — when
        // the channel is truly full it hard-drops (dropped_full) as ADR 0009
        // already specified. WHY it matters: preserving EAGER under bursts
        // keeps payload delivery flowing while sacrificing only frames that
        // PlumTree can recover via IHAVE/IWANT.
        use saorsa_gossip_pubsub::GossipMessage;
        use saorsa_gossip_types::{MessageHeader, MessageKind, TopicId};

        fn frame(kind: MessageKind) -> Bytes {
            let msg = GossipMessage {
                header: MessageHeader {
                    version: 1,
                    topic: TopicId::new([0u8; 32]),
                    msg_id: [0u8; 32],
                    kind,
                    hop: 0,
                    ttl: 10,
                    payload_hash: None,
                    created_at_secs: None,
                },
                payload: None,
                // Structurally valid fixed sizes (ML-DSA-65 signature +
                // public key) so the pump's header inspection accepts the
                // frame; the shed gate never verifies the signature itself.
                signature: vec![0u8; 3309],
                public_key: vec![0u8; 1952],
            };
            postcard::to_stdvec(&msg).expect("frame serializes").into()
        }

        // Capacity 20: the shed threshold (available*10 < max) activates at
        // available <= 1, so 19/20 full still leaves one slot to prove the
        // control frame is shed while EAGER claims that slot.
        let (tx, _rx) = mpsc::channel::<GossipPayload>(20);
        let diagnostics = RecvPumpDiagnostics::new();
        let peer = ant_quic::PeerId([11; 32]);

        for _ in 0..19 {
            tx.try_send(GossipPayload {
                peer_id: peer,
                data: Bytes::from_static(b"x"),
                enqueued_at: Instant::now(),
                session: None,
            })
            .expect("prefill should fit");
        }
        assert_eq!(tx.capacity(), 1, "channel should have one free slot");

        // IHAVE (recoverable control) is shed; the free slot is preserved.
        let ihave = forward_gossip_payload(
            &tx,
            peer,
            GossipStreamType::PubSub,
            frame(MessageKind::IHave),
            None,
            "recv_pubsub_tx",
            &diagnostics,
            None,
        )
        .await
        .unwrap();
        assert_eq!(ihave, ForwardGossipOutcome::Shed);
        assert_eq!(
            tx.capacity(),
            1,
            "shedding a control frame must not consume the preserved slot"
        );

        // EAGER (data) is NOT shed: it claims the preserved slot.
        let eager = forward_gossip_payload(
            &tx,
            peer,
            GossipStreamType::PubSub,
            frame(MessageKind::Eager),
            None,
            "recv_pubsub_tx",
            &diagnostics,
            None,
        )
        .await
        .unwrap();
        assert_eq!(eager, ForwardGossipOutcome::Enqueued);
        assert_eq!(tx.capacity(), 0, "EAGER must claim the preserved slot");

        // Channel now full: EAGER hard-drops (dropped_full), never silently shed.
        let eager_full = forward_gossip_payload(
            &tx,
            peer,
            GossipStreamType::PubSub,
            frame(MessageKind::Eager),
            None,
            "recv_pubsub_tx",
            &diagnostics,
            None,
        )
        .await
        .unwrap();
        assert_eq!(eager_full, ForwardGossipOutcome::DroppedFull);

        let snapshot = diagnostics.snapshot();
        assert_eq!(
            snapshot.pubsub.shed_priority, 1,
            "exactly one recoverable control frame shed"
        );
        assert_eq!(
            snapshot.pubsub.dropped_full, 1,
            "EAGER hard-dropped exactly once when the channel was full"
        );
        assert_eq!(
            snapshot.pubsub.enqueued_total, 1,
            "exactly one EAGER enqueued into the preserved slot"
        );
    }

    #[test]
    fn pubsub_control_shed_decision_is_priority_aware() {
        // #810: under near-overload (pressure is checked by the caller), the
        // shed decision — eligible kind via the cheap peek AND NOT a Critical
        // topic — must exempt Critical control entirely while keeping
        // Normal/Bulk control shedding bounded exactly as before.
        use saorsa_gossip_pubsub::GossipMessage;
        use saorsa_gossip_types::{MessageHeader, MessageKind, TopicId, TopicPriority};

        fn frame(kind: MessageKind, topic: TopicId) -> Bytes {
            let msg = GossipMessage {
                header: MessageHeader {
                    version: 1,
                    topic,
                    msg_id: [0u8; 32],
                    kind,
                    hop: 0,
                    ttl: 10,
                    payload_hash: None,
                    created_at_secs: None,
                },
                payload: None,
                signature: vec![0u8; 3309],
                public_key: vec![0u8; 1952],
            };
            postcard::to_stdvec(&msg).expect("frame serializes").into()
        }

        let critical_topic = TopicId::new([7u8; 32]);
        let slot: Arc<OnceLock<PubsubTopicPriorityResolver>> = Arc::new(OnceLock::new());
        assert!(
            slot.get().is_none(),
            "precondition: slot empty (pre-wiring state)"
        );

        // The exact composition the pressured pump applies, per frame.
        let sheds = |data: &Bytes| -> bool {
            saorsa_gossip_pubsub::peek_message_kind(data).is_some_and(is_pubsub_shed_eligible)
                && !is_critical_pubsub_control(data, Some(&slot))
        };

        // Before the runtime wires the resolver, everything eligible sheds
        // (the pre-#810 fail-safe default).
        let critical_ihave = frame(MessageKind::IHave, critical_topic);
        assert!(sheds(&critical_ihave), "unwired slot: pre-#810 behaviour");

        // After wiring: Critical control is exempt, Normal/Bulk is not.
        let normal_topic = TopicId::new([0u8; 32]);
        let bulk_topic = TopicId::new([9u8; 32]);
        assert!(slot
            .set(PubsubTopicPriorityResolver::new(move |topic| {
                if *topic == critical_topic {
                    TopicPriority::Critical
                } else if *topic == bulk_topic {
                    TopicPriority::Bulk
                } else {
                    TopicPriority::Normal
                }
            }))
            .is_ok());
        assert!(
            !sheds(&frame(MessageKind::IHave, critical_topic)),
            "Critical IHAVE is never proactively shed"
        );
        assert!(
            !sheds(&frame(MessageKind::IWant, critical_topic)),
            "Critical IWANT is never proactively shed"
        );
        assert!(
            !sheds(&frame(MessageKind::AntiEntropy, critical_topic)),
            "Critical anti-entropy is never proactively shed"
        );
        assert!(
            sheds(&frame(MessageKind::IHave, normal_topic)),
            "Normal control shedding is unchanged"
        );
        assert!(
            sheds(&frame(MessageKind::IWant, bulk_topic)),
            "Bulk control shedding is unchanged"
        );
        assert!(
            !sheds(&frame(MessageKind::Eager, bulk_topic)),
            "EAGER (data) is never proactively shed regardless of priority"
        );

        // A structurally malformed control frame (bad signature/key sizes)
        // keeps the cheap kind peek, and falls back to Normal for the topic:
        // still shed, exactly as pre-#810 (review item 3).
        let malformed = {
            let msg = GossipMessage {
                header: MessageHeader {
                    version: 1,
                    topic: critical_topic,
                    msg_id: [0u8; 32],
                    kind: MessageKind::IHave,
                    hop: 0,
                    ttl: 10,
                    payload_hash: None,
                    created_at_secs: None,
                },
                payload: None,
                signature: Vec::new(),
                public_key: Vec::new(),
            };
            Bytes::from(postcard::to_stdvec(&msg).expect("frame serializes"))
        };
        assert!(
            saorsa_gossip_pubsub::peek_message_kind(&malformed)
                .is_some_and(is_pubsub_shed_eligible),
            "kind peek still recognises the malformed control frame"
        );
        assert!(
            !is_critical_pubsub_control(&malformed, Some(&slot)),
            "uninspectable header falls back to Normal (not Critical)"
        );
        assert!(sheds(&malformed), "malformed control sheds as pre-#810");
    }

    #[tokio::test]
    async fn recv_pump_topic_priority_slot_is_lazily_wired_by_the_runtime() {
        // #810 wiring (review item 2, r2 form): the receiver task is spawned
        // inside `NetworkNode::new`, BEFORE `GossipRuntime` exists. The
        // pump's captured handle must therefore be the SHARED resolver slot
        // (read lazily per pressured frame), never a spawn-time snapshot —
        // a snapshot is always empty, so the Critical exemption never runs
        // and every node still sheds Critical IHAVE/IWANT. This test takes
        // its handle from the pump's single capture site
        // (`receiver_topic_priority_handle`, exactly what `spawn_receiver`
        // captures) around the REAL construction path, so reintroducing the
        // snapshot at that site fails here.
        use crate::gossip::runtime::GossipRuntime;
        use crate::gossip::GossipConfig;
        use saorsa_gossip_types::TopicId;

        let network = NetworkNode::new(
            NetworkConfig {
                bind_addr: Some("127.0.0.1:0".parse().expect("loopback addr literal")),
                bootstrap_nodes: Vec::new(),
                mdns_enabled: false,
                port_mapping_enabled: false,
                ..NetworkConfig::default()
            },
            None,
            None,
        )
        .await
        .expect("network node");

        // The exact handle the spawned pump captured.
        let pump_handle = network
            .receiver_captured_priority
            .get()
            .expect("spawn_receiver recorded the handle it moved into the pump")
            .clone();
        assert!(
            pump_handle.get().is_none(),
            "pre-runtime: the pump's slot is empty"
        );

        // The real wiring: GossipRuntime::new constructs PubSubManager and
        // installs the registry-backed resolver into the shared slot.
        let runtime = GossipRuntime::new(
            GossipConfig::default(),
            Arc::new(network),
            crate::gossip::pubsub::test_support::signing_context(),
        )
        .await
        .expect("gossip runtime");
        assert!(
            Arc::ptr_eq(&pump_handle, &runtime_network_slot(&runtime)),
            "the pump's captured handle IS the slot the runtime filled"
        );
        assert!(
            pump_handle.get().is_some(),
            "the already-spawned pump must observe the resolver the runtime installed"
        );

        // The resolver answers through the real registry:
        // `x0x.identity.announce.v2` is statically registered Critical; an
        // arbitrary unregistered topic reads Normal (the documented
        // relay-side limit).
        let identity_announce = TopicId::from_entity(b"x0x.identity.announce.v2");
        assert!(
            is_critical_pubsub_control(
                &critical_topic_frame(identity_announce),
                Some(&pump_handle)
            ),
            "the pump's captured handle resolves a registered Critical topic"
        );
        assert_eq!(
            pump_handle
                .get()
                .expect("resolver installed")
                .resolve(&TopicId::new([42u8; 32])),
            saorsa_gossip_types::TopicPriority::Normal,
            "unregistered topics read Normal through the same slot"
        );

        runtime.shutdown().await.expect("runtime shutdown");

        fn runtime_network_slot(
            runtime: &GossipRuntime,
        ) -> Arc<OnceLock<PubsubTopicPriorityResolver>> {
            runtime.network().pubsub_topic_priority_slot()
        }

        fn critical_topic_frame(topic: saorsa_gossip_types::TopicId) -> Bytes {
            use saorsa_gossip_pubsub::GossipMessage;
            use saorsa_gossip_types::{MessageHeader, MessageKind};
            let msg = GossipMessage {
                header: MessageHeader {
                    version: 1,
                    topic,
                    msg_id: [0u8; 32],
                    kind: MessageKind::IHave,
                    hop: 0,
                    ttl: 10,
                    payload_hash: None,
                    created_at_secs: None,
                },
                payload: None,
                signature: vec![0u8; 3309],
                public_key: vec![0u8; 1952],
            };
            Bytes::from(postcard::to_stdvec(&msg).expect("frame serializes"))
        }
    }

    #[tokio::test]
    async fn recv_pump_preserves_critical_control_under_pressure_but_sheds_bulk() {
        // #810 (Rule 9): the >90% proactive control shed must be
        // priority-aware. A Critical-topic control frame — the
        // `x0x/dm/v1/*` IHAVE/IWANT lazy repair that fixes #807 — must
        // still reach PubSub when the queue is near-full, while Bulk
        // control is still shed. On the pre-#810 kind-only shed both
        // frames are dropped, so the Critical assertions below fail.
        use saorsa_gossip_pubsub::GossipMessage;
        use saorsa_gossip_types::{MessageHeader, MessageKind, TopicId, TopicPriority};

        fn frame(kind: MessageKind, topic: TopicId) -> Bytes {
            let msg = GossipMessage {
                header: MessageHeader {
                    version: 1,
                    topic,
                    msg_id: [0u8; 32],
                    kind,
                    hop: 0,
                    ttl: 10,
                    payload_hash: None,
                    created_at_secs: None,
                },
                payload: None,
                // Structurally valid fixed sizes so the pump's header
                // inspection accepts the frame.
                signature: vec![0u8; 3309],
                public_key: vec![0u8; 1952],
            };
            postcard::to_stdvec(&msg).expect("frame serializes").into()
        }

        let critical_topic = TopicId::new([7u8; 32]);
        let bulk_topic = TopicId::new([9u8; 32]);
        let slot: Arc<OnceLock<PubsubTopicPriorityResolver>> = Arc::new(OnceLock::new());
        assert!(slot
            .set(PubsubTopicPriorityResolver::new(move |topic| {
                if *topic == critical_topic {
                    TopicPriority::Critical
                } else if *topic == bulk_topic {
                    TopicPriority::Bulk
                } else {
                    TopicPriority::Normal
                }
            }))
            .is_ok());
        let peer = ant_quic::PeerId([11; 32]);

        fn prefill(tx: &tokio::sync::mpsc::Sender<GossipPayload>, peer: ant_quic::PeerId) {
            for _ in 0..19 {
                tx.try_send(GossipPayload {
                    peer_id: peer,
                    data: Bytes::from_static(b"x"),
                    enqueued_at: Instant::now(),
                    session: None,
                })
                .expect("prefill should fit");
            }
            assert_eq!(tx.capacity(), 1, "channel should have one free slot");
        }

        // Critical IHAVE claims the last slot instead of being shed.
        let (tx, _rx) = mpsc::channel::<GossipPayload>(20);
        let diagnostics = RecvPumpDiagnostics::new();
        prefill(&tx, peer);
        let critical = forward_gossip_payload(
            &tx,
            peer,
            GossipStreamType::PubSub,
            frame(MessageKind::IHave, critical_topic),
            None,
            "recv_pubsub_tx",
            &diagnostics,
            Some(&slot),
        )
        .await
        .unwrap();
        assert_eq!(
            critical,
            ForwardGossipOutcome::Enqueued,
            "Critical IHAVE must reach PubSub under near-overload"
        );
        assert_eq!(
            tx.capacity(),
            0,
            "the Critical frame consumed the last slot"
        );
        assert_eq!(
            diagnostics.snapshot().pubsub.shed_priority,
            0,
            "preserving Critical control must not count as a shed"
        );

        // Bulk IHAVE on the now-full queue is still shed (bounded as before).
        let bulk = forward_gossip_payload(
            &tx,
            peer,
            GossipStreamType::PubSub,
            frame(MessageKind::IHave, bulk_topic),
            None,
            "recv_pubsub_tx",
            &diagnostics,
            Some(&slot),
        )
        .await
        .unwrap();
        assert_eq!(
            bulk,
            ForwardGossipOutcome::Shed,
            "Bulk control shedding is unchanged under near-overload"
        );
        assert_eq!(
            diagnostics.snapshot().pubsub.shed_priority,
            1,
            "exactly the Bulk control frame was shed"
        );

        // Critical IWANT is preserved the same way (fresh queue).
        let (tx, _rx) = mpsc::channel::<GossipPayload>(20);
        let diagnostics = RecvPumpDiagnostics::new();
        prefill(&tx, peer);
        let critical_iwant = forward_gossip_payload(
            &tx,
            peer,
            GossipStreamType::PubSub,
            frame(MessageKind::IWant, critical_topic),
            None,
            "recv_pubsub_tx",
            &diagnostics,
            Some(&slot),
        )
        .await
        .unwrap();
        assert_eq!(
            critical_iwant,
            ForwardGossipOutcome::Enqueued,
            "Critical IWANT must reach PubSub under near-overload"
        );
        assert_eq!(diagnostics.snapshot().pubsub.shed_priority, 0);

        // Without a resolver installed the pump keeps the pre-#810
        // behaviour for every topic (fail-safe default).
        let (tx, _rx) = mpsc::channel::<GossipPayload>(20);
        let diagnostics = RecvPumpDiagnostics::new();
        prefill(&tx, peer);
        let unresolved = forward_gossip_payload(
            &tx,
            peer,
            GossipStreamType::PubSub,
            frame(MessageKind::IHave, critical_topic),
            None,
            "recv_pubsub_tx",
            &diagnostics,
            None,
        )
        .await
        .unwrap();
        assert_eq!(
            unresolved,
            ForwardGossipOutcome::Shed,
            "no resolver installed: pre-#810 shed behaviour is retained"
        );
    }

    #[tokio::test]
    async fn recv_pump_drop_warn_is_rate_limited() {
        // Saturate PubSub channel and confirm the drop WARN limiter only
        // releases on the configured interval boundary. The drop counter
        // remains the authoritative signal; the WARN should fire sparsely.
        let limiter = ChannelPressureInfoLimiter::default();
        let key = channel_pressure_key("recv_pubsub_tx", Some(GossipStreamType::PubSub));
        let start = Instant::now();
        assert!(limiter.should_emit(key, start, CHANNEL_PRESSURE_INFO_INTERVAL));
        // Subsequent drops within the interval do not re-emit.
        for offset_ms in [10, 100, 1_000, 5_000, 29_999] {
            assert!(!limiter.should_emit(
                key,
                start + Duration::from_millis(offset_ms),
                CHANNEL_PRESSURE_INFO_INTERVAL,
            ));
        }
        // After the interval, the next drop WARN releases.
        assert!(limiter.should_emit(
            key,
            start + CHANNEL_PRESSURE_INFO_INTERVAL + Duration::from_millis(1),
            CHANNEL_PRESSURE_INFO_INTERVAL,
        ));
    }

    #[tokio::test]
    async fn warn_forward_channel_pressure_warn_limiter_is_independent_of_info_and_drop() {
        // Three limiter instances must hold their own state so that a >50%
        // INFO emission cannot suppress a subsequent >80% WARN, and the drop
        // WARN limiter cannot suppress either pressure log. Each is a fresh
        // ChannelPressureInfoLimiter — sharing the same underlying type is
        // intentional, but the three statics in production must be distinct.
        let info = ChannelPressureInfoLimiter::default();
        let warn = ChannelPressureInfoLimiter::default();
        let drop = ChannelPressureInfoLimiter::default();
        let key = channel_pressure_key("recv_pubsub_tx", Some(GossipStreamType::PubSub));
        let now = Instant::now();
        assert!(info.should_emit(key, now, CHANNEL_PRESSURE_INFO_INTERVAL));
        assert!(warn.should_emit(key, now, CHANNEL_PRESSURE_INFO_INTERVAL));
        assert!(drop.should_emit(key, now, CHANNEL_PRESSURE_INFO_INTERVAL));
        // Each limiter independently rate-limits its own next emission.
        assert!(!info.should_emit(
            key,
            now + Duration::from_secs(1),
            CHANNEL_PRESSURE_INFO_INTERVAL,
        ));
        assert!(!warn.should_emit(
            key,
            now + Duration::from_secs(1),
            CHANNEL_PRESSURE_INFO_INTERVAL,
        ));
        assert!(!drop.should_emit(
            key,
            now + Duration::from_secs(1),
            CHANNEL_PRESSURE_INFO_INTERVAL,
        ));
    }

    #[tokio::test]
    async fn recv_pump_records_dequeue_dwell() {
        let (tx, rx) = mpsc::channel(1);
        let rx = Arc::new(tokio::sync::Mutex::new(rx));
        let diagnostics = RecvPumpDiagnostics::new();
        let peer = ant_quic::PeerId([8; 32]);

        forward_gossip_payload(
            &tx,
            peer,
            GossipStreamType::PubSub,
            Bytes::from_static(b"payload"),
            None,
            "recv_pubsub_tx",
            &diagnostics,
            None,
        )
        .await
        .unwrap();
        let (got_peer, got_data) = NetworkNode::receive_from_gossip_channel(
            &rx,
            &diagnostics,
            GossipStreamType::PubSub,
            "PubSub",
        )
        .await
        .unwrap();

        assert_eq!(got_peer, ant_to_gossip_peer_id(&peer));
        assert_eq!(got_data, Bytes::from_static(b"payload"));
        let snapshot = diagnostics.snapshot();
        assert_eq!(snapshot.pubsub.dequeued_total, 1);
        assert_eq!(snapshot.pubsub.enqueued_total, 1);
    }
}

#[cfg(test)]
mod message_tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn test_message_creation() {
        let sender = [1; 32];
        let topic = "test".to_string();
        let payload = b"Hello".to_vec();

        let msg = Message::new(sender, topic.clone(), payload.clone()).unwrap();

        assert_eq!(msg.sender, sender);
        assert_eq!(msg.topic, topic);
        assert_eq!(msg.payload, payload);
        assert!(msg.timestamp > 0);
        assert_eq!(msg.sequence, 0);
        assert_ne!(msg.id, [0; 32]);
    }

    #[test]
    fn test_message_with_sequence() {
        let sender = [2; 32];
        let topic = "ordered".to_string();
        let payload = b"Message 42".to_vec();
        let sequence = 42u64;

        let msg = Message::with_sequence(sender, topic, payload, sequence).unwrap();

        assert_eq!(msg.sequence, 42);
        assert_eq!(msg.sender, sender);
    }

    #[test]
    fn test_message_json_roundtrip() {
        let sender = [3; 32];
        let topic = "json".to_string();
        let payload = b"Test payload".to_vec();

        let original = Message::new(sender, topic, payload).unwrap();

        let json = original.to_json().unwrap();
        let deserialized = Message::from_json(&json).unwrap();

        assert_eq!(original, deserialized);
    }

    #[test]
    fn test_message_binary_roundtrip() {
        let sender = [4; 32];
        let topic = "binary".to_string();
        let payload = b"Binary test".to_vec();

        let original = Message::new(sender, topic, payload).unwrap();

        let binary = original.to_binary().unwrap();
        let deserialized = Message::from_binary(&binary).unwrap();

        assert_eq!(original, deserialized);
    }

    #[test]
    fn test_message_binary_size() {
        let sender = [6; 32];
        let topic = "sizing".to_string();
        let payload = b"Payload for size test".to_vec();

        let msg = Message::new(sender, topic, payload).unwrap();

        let binary_size = msg.binary_size().unwrap();
        assert!(binary_size > 0);

        let json_size = msg.json_size().unwrap();
        assert!(json_size > 0);

        assert!(json_size > binary_size);
    }

    #[test]
    fn test_message_empty_payload() {
        let sender = [7; 32];
        let topic = "empty".to_string();
        let payload = Vec::new();

        let msg = Message::new(sender, topic, payload).unwrap();

        assert_eq!(msg.payload.len(), 0);
        assert_ne!(msg.id, [0; 32]);
    }

    #[test]
    fn test_message_large_payload() {
        let sender = [8; 32];
        let topic = "large".to_string();
        let payload = vec![42u8; 10000];

        let msg = Message::new(sender, topic, payload.clone()).unwrap();

        assert_eq!(msg.payload.len(), 10000);
        assert_eq!(msg.payload, payload);
    }

    #[test]
    fn test_message_unicode_topic() {
        let sender = [10; 32];
        let topic = "тема/главная/система".to_string();
        let payload = b"Unicode test".to_vec();

        let msg = Message::new(sender, topic.clone(), payload).unwrap();

        assert_eq!(msg.topic, topic);

        let json = msg.to_json().unwrap();
        let deserialized = Message::from_json(&json).unwrap();
        assert_eq!(deserialized.topic, topic);
    }

    #[test]
    fn test_current_timestamp_positive() {
        let ts = current_timestamp().unwrap();
        assert!(ts > 1600000000);
        assert!(ts < 2000000000);
    }

    #[test]
    fn default_max_connections_value() {
        assert_eq!(default_max_connections(), 32);
    }

    #[test]
    fn default_port_mapping_enabled_value() {
        assert!(default_port_mapping_enabled());
    }

    #[test]
    fn default_mdns_enabled_value() {
        assert!(default_mdns_enabled());
    }

    #[test]
    fn relay_service_defaults_on_for_library_config() {
        assert!(default_relay_service_enabled());
        assert!(NetworkConfig::default().relay_service_enabled);
    }

    #[test]
    fn relay_service_default_follows_participation_mode() {
        use crate::gossip::ParticipationMode;
        assert!(resolve_relay_service_enabled(None, ParticipationMode::Full));
        assert!(!resolve_relay_service_enabled(
            None,
            ParticipationMode::Leaf
        ));
    }

    #[test]
    fn relay_service_explicit_value_wins_over_mode() {
        use crate::gossip::ParticipationMode;
        for mode in [ParticipationMode::Leaf, ParticipationMode::Full] {
            assert!(resolve_relay_service_enabled(Some(true), mode));
            assert!(!resolve_relay_service_enabled(Some(false), mode));
        }
    }

    #[test]
    fn nat64_synthesis_defaults_on_and_supports_opt_out() {
        assert!(default_nat64_synthesis());
        assert!(NetworkConfig::default().nat64_synthesis);
        let from_empty: NetworkConfig = serde_json::from_str("{}").expect("empty JSON parses");
        assert!(from_empty.nat64_synthesis);
        let opt_out: NetworkConfig =
            serde_json::from_str(r#"{"nat64_synthesis": false}"#).expect("opt-out parses");
        assert!(!opt_out.nat64_synthesis);
    }

    #[test]
    fn phase3_network_config_defaults_serde_and_keep_alive_policy_parser() {
        let cfg = NetworkConfig::default();
        assert_eq!(
            cfg.relay_forward_mode,
            ant_quic::masque::RelayForwardMode::Hybrid
        );
        assert!(cfg.auto_migrate);
        assert!(cfg.standby_relay_failover);
        assert!(cfg.nat64_synthesis);
        assert_eq!(
            cfg.keep_alive_policy,
            ant_quic::KeepAlivePolicy::path_adaptive()
        );

        let from_empty: NetworkConfig = serde_json::from_str("{}").expect("empty JSON parses");
        assert_eq!(
            from_empty.relay_forward_mode,
            ant_quic::masque::RelayForwardMode::Hybrid
        );
        assert!(from_empty.auto_migrate);
        assert!(from_empty.standby_relay_failover);
        assert!(from_empty.nat64_synthesis);
        assert_eq!(
            from_empty.keep_alive_policy,
            ant_quic::KeepAlivePolicy::path_adaptive()
        );

        let opt_out: NetworkConfig = serde_json::from_str(
            r#"{"relay_forward_mode":"stream","auto_migrate":false,"standby_relay_failover":false,"nat64_synthesis":false,"keep_alive_policy":"fixed"}"#,
        )
        .expect("opt-out JSON parses");
        assert_eq!(
            opt_out.relay_forward_mode,
            ant_quic::masque::RelayForwardMode::Stream
        );
        assert!(!opt_out.auto_migrate);
        assert!(!opt_out.standby_relay_failover);
        assert!(!opt_out.nat64_synthesis);
        assert_eq!(opt_out.keep_alive_policy, ant_quic::KeepAlivePolicy::Fixed);

        let round_trip: NetworkConfig =
            serde_json::from_str(&serde_json::to_string(&opt_out).expect("serialize"))
                .expect("round-trip deserialize");
        assert_eq!(
            round_trip.keep_alive_policy,
            ant_quic::KeepAlivePolicy::Fixed
        );

        assert_eq!(
            parse_keep_alive_policy("path_adaptive").unwrap(),
            ant_quic::KeepAlivePolicy::path_adaptive()
        );
        assert_eq!(
            parse_keep_alive_policy("PATH_ADAPTIVE").unwrap(),
            ant_quic::KeepAlivePolicy::path_adaptive()
        );
        assert_eq!(
            parse_keep_alive_policy("fixed").unwrap(),
            ant_quic::KeepAlivePolicy::Fixed
        );
        let err = parse_keep_alive_policy("BadValue").unwrap_err();
        assert!(err.contains("keep_alive_policy") && err.contains("BadValue"));
    }

    #[test]
    fn force_advertise_public_defaults_false_and_round_trips() {
        assert!(!NetworkConfig::default().force_advertise_public);
        let from_empty: NetworkConfig = serde_json::from_str("{}").expect("empty JSON parses");
        assert!(!from_empty.force_advertise_public);
        let opted_in: NetworkConfig = serde_json::from_str(r#"{"force_advertise_public": true}"#)
            .expect("opt-in JSON parses");
        assert!(opted_in.force_advertise_public);
    }

    #[test]
    fn is_plausibly_public_requires_global_scope_or_opt_in() {
        let port_mapped_only = ant_quic::NodeStatus {
            direct_reachability_scope: None,
            port_mapping_active: true,
            has_global_address: true,
            ..ant_quic::NodeStatus::default()
        };
        assert!(!is_plausibly_public(&port_mapped_only, false));
        assert!(is_plausibly_public(&port_mapped_only, true));

        let local_only = ant_quic::NodeStatus {
            direct_reachability_scope: Some(ant_quic::ReachabilityScope::LocalNetwork),
            port_mapping_active: true,
            can_receive_direct: true,
            ..ant_quic::NodeStatus::default()
        };
        assert!(!is_plausibly_public(&local_only, false));
        assert!(is_plausibly_public(&local_only, true));

        let global = ant_quic::NodeStatus {
            direct_reachability_scope: Some(ant_quic::ReachabilityScope::Global),
            ..ant_quic::NodeStatus::default()
        };
        assert!(is_plausibly_public(&global, false));
        assert!(is_plausibly_public(&global, true));
    }

    #[test]
    fn community_relay_quota_respects_upload_cap_and_bounds() {
        let uncapped = compute_community_relay_quota(None);
        assert_eq!(uncapped.max_sessions, DEFAULT_COMMUNITY_RELAY_MAX_SESSIONS);
        assert_eq!(
            uncapped.max_global_bytes_per_sec,
            DEFAULT_COMMUNITY_RELAY_GLOBAL_BPS
        );
        assert_eq!(uncapped.max_sessions, 8);
        assert_eq!(uncapped.max_global_bytes_per_sec, 250_000);
        assert_eq!(uncapped.max_session_bytes_per_sec, 62_500);
        assert!(uncapped.max_global_bytes_per_sec / uncapped.max_session_bytes_per_sec >= 4);
        assert_eq!(
            uncapped.session_idle_timeout_secs,
            DEFAULT_COMMUNITY_RELAY_IDLE_TIMEOUT_SECS
        );

        let disabled = compute_community_relay_quota(Some(0.0));
        assert_eq!(disabled, uncapped);

        let ten_mbps = compute_community_relay_quota(Some(10.0));
        assert_eq!(ten_mbps.max_global_bytes_per_sec, 250_000);
        assert_eq!(ten_mbps.max_session_bytes_per_sec, 62_500);

        let five_mbps = compute_community_relay_quota(Some(5.0));
        assert_eq!(five_mbps.max_global_bytes_per_sec, 187_500);
        assert_eq!(five_mbps.max_session_bytes_per_sec, 62_500);

        // 1 Mbps = 125_000 B/s -> 30% = 37_500 B/s -> floored to 64 KiB/s (65_536 <= 125_000).
        let one_mbps = compute_community_relay_quota(Some(1.0));
        assert_eq!(
            one_mbps.max_global_bytes_per_sec,
            MIN_COMMUNITY_RELAY_GLOBAL_BPS
        );
        assert_eq!(one_mbps.max_session_bytes_per_sec, 62_500);

        // Tiny 0.1 Mbps = 12_500 B/s -> never exceeds configured upload cap.
        let tiny = compute_community_relay_quota(Some(0.1));
        assert_eq!(tiny.max_global_bytes_per_sec, 12_500);
        assert_eq!(tiny.max_session_bytes_per_sec, 12_500);

        // Non-finite / negative falls back safely to default bounded policy.
        assert_eq!(compute_community_relay_quota(Some(f64::NAN)), uncapped);
        assert_eq!(compute_community_relay_quota(Some(-5.0)), uncapped);
    }

    #[test]
    fn should_auto_enable_community_relay_honours_explicit_override() {
        let default_quota = compute_community_relay_quota(None);
        let tiny_quota = compute_community_relay_quota(Some(0.1));
        assert!(should_auto_enable_community_relay(
            None,
            true,
            true,
            default_quota
        ));
        assert!(!should_auto_enable_community_relay(
            None,
            true,
            false,
            default_quota
        ));
        assert!(!should_auto_enable_community_relay(
            None,
            false,
            true,
            default_quota
        ));
        assert!(!should_auto_enable_community_relay(
            Some(false),
            true,
            true,
            default_quota
        ));
        assert!(!should_auto_enable_community_relay(
            Some(true),
            true,
            true,
            default_quota
        ));
        assert!(!should_auto_enable_community_relay(
            None, true, true, tiny_quota
        ));
    }

    #[tokio::test]
    async fn runtime_relay_service_toggle_applies_community_quota_and_disables() {
        let config = NetworkConfig {
            bind_addr: Some("127.0.0.1:0".parse().expect("loopback")),
            bootstrap_nodes: Vec::new(),
            port_mapping_enabled: false,
            mdns_enabled: false,
            relay_service_enabled: false,
            ..NetworkConfig::default()
        };
        let node = NetworkNode::new(config, None, None)
            .await
            .expect("loopback node");
        assert!(
            !node
                .node_status()
                .await
                .expect("status")
                .relay_service_enabled
        );

        let policy = compute_community_relay_quota(Some(10.0));
        assert!(
            node.set_relay_service_enabled_with_quota(true, policy)
                .await
        );
        assert!(
            node.node_status()
                .await
                .expect("status")
                .relay_service_enabled
        );
        let applied = node.relay_service_quota().await.expect("quota");
        assert_eq!(applied, policy.to_ant_quic_quota());

        assert!(node.set_relay_service_enabled(false).await);
        assert!(
            !node
                .node_status()
                .await
                .expect("status")
                .relay_service_enabled
        );
        node.shutdown().await;
    }

    #[test]
    fn default_connection_timeout_value() {
        assert_eq!(default_connection_timeout(), Duration::from_secs(30));
    }

    #[test]
    fn default_stats_interval_value() {
        assert_eq!(default_stats_interval(), Duration::from_secs(60));
    }

    #[test]
    fn default_max_peers_per_ip_value() {
        assert_eq!(default_max_peers_per_ip(), 3);
    }

    #[test]
    fn network_config_defaults_are_consistent() {
        let config = NetworkConfig::default();
        assert_eq!(config.max_connections, default_max_connections());
        assert_eq!(config.port_mapping_enabled, default_port_mapping_enabled());
        assert_eq!(config.mdns_enabled, default_mdns_enabled());
        assert_eq!(config.connection_timeout, default_connection_timeout());
        assert_eq!(config.stats_interval, default_stats_interval());
        assert_eq!(config.max_peers_per_ip, default_max_peers_per_ip());
    }
}

/// Revert-guard for issue #302: identity check must precede cache bookkeeping
/// in `connect_peer_with_addrs`.
///
/// If this test is reverted to the old order (bookkeeping before identity check)
/// the test will fail because:
///   - the impostor peer will appear in the bootstrap cache with a success record
///   - the impostor connection will remain open in connected_peers
///
/// WHY: A stale cache entry pointing at a different host ("Carol") used to cause
/// Carol to gain a `record_success` and a live leaked connection whenever
/// `connect_peer_with_addrs(alice_id, carol_addr)` was called. Fixing the order
/// ensures no bookkeeping runs on a mismatched peer.
#[cfg(test)]
mod identity_before_bookkeeping_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    /// `connect_peer_with_addrs` with a mismatched peer_id must:
    ///   1. return Err (not Ok with the impostor's peer_id)
    ///   2. NOT emit a `PeerConnected` event for the impostor
    ///   3. record_failure for the requested (stale) peer_id, not the impostor
    ///
    /// WHY the two revert guards matter:
    ///
    /// BEFORE fix: `connect_peer_with_addrs(fake_peer_id, [b_addr])` returned
    ///   `Ok((addr, b_real_peer_id))` — success with the wrong peer_id. Cache
    ///   bookkeeping (`add_from_connection` + `record_success`) already ran for
    ///   whoever answered, and `PeerConnected` was emitted for the impostor.
    ///
    /// AFTER fix: returns `Err(...)`. The identity gate fires before any cache
    ///   bookkeeping or event emission. If the gate is removed or moved after
    ///   bookkeeping, guard 1 fails (is_ok). If only the Err return is kept but
    ///   the emit_event call is accidentally left before the gate, guard 2 fails
    ///   (PeerConnected is received on the subscription channel).
    #[tokio::test]
    async fn mismatched_dial_returns_err_and_does_not_emit_peer_connected() {
        // Block B from being accepted inbound by A so the accept loop cannot
        // emit PeerConnected on a concurrent path, which would interfere with
        // the subscription check below.
        let a_fake_allowlist: std::collections::HashSet<[u8; 32]> = {
            let mut set = std::collections::HashSet::new();
            set.insert([0xFFu8; 32]); // impossible peer — blocks all inbound
            set
        };
        let config_a = NetworkConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            bootstrap_nodes: Vec::new(),
            inbound_allowlist: a_fake_allowlist,
            mdns_enabled: false,
            ..NetworkConfig::default()
        };
        let config_b = NetworkConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            bootstrap_nodes: Vec::new(),
            mdns_enabled: false,
            ..NetworkConfig::default()
        };

        let cache_dir_a = tempfile::tempdir().unwrap();
        let cache_config_a = ant_quic::BootstrapCacheConfig::builder()
            .cache_dir(cache_dir_a.path().join("peers"))
            .min_peers_to_save(0)
            .persist(false)
            .build();

        let node_a = NetworkNode::new(config_a, Some(cache_config_a), None)
            .await
            .expect("node_a creation failed");
        let node_b = NetworkNode::new(config_b, None, None)
            .await
            .expect("node_b creation failed");

        let b_bound = node_b
            .bound_addr()
            .await
            .expect("node_b must have a bound address");
        let b_addr: SocketAddr = format!("127.0.0.1:{}", b_bound.port()).parse().unwrap();
        let b_real_peer_id = node_b.peer_id();

        let fake_peer_id = ant_quic::PeerId([0xAAu8; 32]);
        assert_ne!(
            fake_peer_id, b_real_peer_id,
            "test invariant: fake_peer_id must not equal b_real_peer_id"
        );

        // Subscribe BEFORE the dial so we can observe whether any
        // PeerConnected event is emitted on the mismatch path.
        let mut event_rx = node_a.subscribe();

        let result = node_a
            .connect_peer_with_addrs(fake_peer_id, vec![b_addr])
            .await;

        // REVERT GUARD 1: identity gate must fire before any cache bookkeeping.
        // Before fix #302 this returned Ok((addr, actual_peer_id)); after the
        // fix it returns Err. Restoring the old order makes this assertion fail.
        assert!(
            result.is_err(),
            "connect_peer_with_addrs must return Err on peer_id mismatch; \
             got Ok — the identity gate was removed or moved after bookkeeping \
             (revert of fix #302). Got: {:?}",
            result
        );

        // REVERT GUARD 2: no PeerConnected must reach subscribers for the
        // impostor. connect_peer_with_addrs returns synchronously, so any
        // event emitted on the mismatch path is already in the channel or
        // will never arrive. If emit_event is accidentally left before the
        // identity gate, try_recv finds the event and the assertion fails.
        match event_rx.try_recv() {
            Err(tokio::sync::broadcast::error::TryRecvError::Empty) => {
                // Correct: no PeerConnected was emitted on the mismatch path.
            }
            Ok(NetworkEvent::PeerConnected { peer_id, .. }) => {
                panic!(
                    "PeerConnected must NOT be emitted for the impostor on identity mismatch; \
                     received PeerConnected for peer {:?} — emit_event fired before the identity \
                     gate (revert of fix #302)",
                    peer_id
                );
            }
            Ok(other) => {
                // A different event (e.g. NatTypeDetected) is irrelevant —
                // only PeerConnected is the prohibited emission here.
                let _ = other;
            }
            Err(tokio::sync::broadcast::error::TryRecvError::Closed) => {}
            Err(tokio::sync::broadcast::error::TryRecvError::Lagged(_)) => {}
        }
    }
}

#[cfg(test)]
mod feeler_tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use ant_quic::bootstrap_cache::{ConnectionStats, PeerCapabilities, PeerSource};

    fn peer(byte: u8) -> AntPeerId {
        ant_quic::PeerId([byte; 32])
    }

    fn global_addr(port: u16) -> SocketAddr {
        SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(1, 2, 3, 4)),
            port,
        )
    }

    fn local_addr(port: u16) -> SocketAddr {
        SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 1)),
            port,
        )
    }

    fn make_peer(
        id: u8,
        addrs: Vec<SocketAddr>,
        stats: ConnectionStats,
        caps: PeerCapabilities,
    ) -> CachedPeer {
        let mut p = CachedPeer::new(peer(id), addrs, PeerSource::Connection);
        p.stats = stats;
        p.capabilities = caps;
        p
    }

    #[test]
    fn select_feeler_skips_self() {
        let own = peer(1);
        let p = make_peer(
            1,
            vec![global_addr(5483)],
            ConnectionStats::default(),
            PeerCapabilities::default(),
        );
        let empty = std::collections::HashSet::new();
        assert!(select_feeler_peer(&[p], &own, &[], &[], &empty, |_| false).is_none());
    }

    #[test]
    fn select_feeler_skips_connected() {
        let own = peer(0);
        let p = make_peer(
            1,
            vec![global_addr(5483)],
            ConnectionStats::default(),
            PeerCapabilities::default(),
        );
        let empty = std::collections::HashSet::new();
        assert!(select_feeler_peer(&[p], &own, &[peer(1)], &[], &empty, |_| false).is_none());
    }

    #[test]
    fn select_feeler_skips_already_verified() {
        let own = peer(0);
        let mut caps = PeerCapabilities::default();
        caps.record_direct_observation(global_addr(5483), std::time::SystemTime::now());
        let p = make_peer(1, vec![global_addr(5483)], ConnectionStats::default(), caps);
        let empty = std::collections::HashSet::new();
        assert!(select_feeler_peer(&[p], &own, &[], &[], &empty, |_| false).is_none());
    }

    #[test]
    fn select_feeler_skips_no_global_addr() {
        let own = peer(0);
        let p = make_peer(
            1,
            vec![local_addr(5483)],
            ConnectionStats::default(),
            PeerCapabilities::default(),
        );
        let empty = std::collections::HashSet::new();
        assert!(select_feeler_peer(&[p], &own, &[], &[], &empty, |_| false).is_none());
    }

    #[test]
    fn select_feeler_skips_failure_backoff() {
        let own = peer(0);
        let stats = ConnectionStats {
            success_count: 1,
            failure_count: 3,
            ..ConnectionStats::default()
        };
        let p = make_peer(
            1,
            vec![global_addr(5483)],
            stats,
            PeerCapabilities::default(),
        );
        let empty = std::collections::HashSet::new();
        assert!(select_feeler_peer(&[p], &own, &[], &[], &empty, |_| false).is_none());
    }

    #[test]
    fn select_feeler_allows_balanced_failures() {
        let own = peer(0);
        let stats = ConnectionStats {
            success_count: 2,
            failure_count: 4,
            ..ConnectionStats::default()
        };
        let p = make_peer(
            1,
            vec![global_addr(5483)],
            stats,
            PeerCapabilities::default(),
        );
        let empty = std::collections::HashSet::new();
        assert!(select_feeler_peer(&[p], &own, &[], &[], &empty, |_| false).is_some());
    }

    #[test]
    fn select_feeler_picks_lowest_quality() {
        let own = peer(0);
        let mut a = make_peer(
            1,
            vec![global_addr(5483)],
            ConnectionStats::default(),
            PeerCapabilities::default(),
        );
        a.quality_score = 0.9;
        let mut b = make_peer(
            2,
            vec![global_addr(5484)],
            ConnectionStats::default(),
            PeerCapabilities::default(),
        );
        b.quality_score = 0.1;
        let empty = std::collections::HashSet::new();
        let result = select_feeler_peer(&[a, b], &own, &[], &[], &empty, |_| false).unwrap();
        assert_eq!(result.peer_id, peer(2));
    }

    #[test]
    fn select_feeler_eligible_peer_returned() {
        let own = peer(0);
        let p = make_peer(
            1,
            vec![global_addr(5483)],
            ConnectionStats::default(),
            PeerCapabilities::default(),
        );
        let empty = std::collections::HashSet::new();
        let result = select_feeler_peer(&[p], &own, &[], &[], &empty, |_| false);
        assert!(result.is_some());
        assert_eq!(result.unwrap().peer_id, peer(1));
    }

    #[test]
    fn select_feeler_skips_recently_probed() {
        let own = peer(0);
        let p = make_peer(
            1,
            vec![global_addr(5483)],
            ConnectionStats::default(),
            PeerCapabilities::default(),
        );
        let mut probed = std::collections::HashSet::new();
        probed.insert(peer(1));
        assert!(select_feeler_peer(&[p], &own, &[], &[], &probed, |_| false).is_none());
    }

    #[test]
    fn select_feeler_skips_suppressed_peer() {
        let own = peer(0);
        let p = make_peer(
            1,
            vec![global_addr(5483)],
            ConnectionStats::default(),
            PeerCapabilities::default(),
        );
        let empty = std::collections::HashSet::new();
        assert!(
            select_feeler_peer(&[p], &own, &[], &[], &empty, |id| id == [1u8; 32]).is_none(),
            "reconnect-suppressed peer must be excluded from feeler selection"
        );
    }

    #[test]
    fn select_feeler_skips_pin_mismatched_peer() {
        let own = peer(0);
        let p = make_peer(
            1,
            vec![global_addr(5483)],
            ConnectionStats::default(),
            PeerCapabilities::default(),
        );
        const EXPECTED_OTHER: [u8; 32] = [9u8; 32];
        const EXPECTED_SLICE: &[&[u8; 32]] = &[&EXPECTED_OTHER];
        let pins = [SeedPeerPin {
            addr: "1.2.3.4:5483",
            expected_peer_ids: EXPECTED_SLICE,
        }];
        let empty = std::collections::HashSet::new();
        assert!(
            select_feeler_peer(&[p], &own, &[], &pins, &empty, |_| false).is_none(),
            "peer whose addresses all fail the seed pin check must be skipped"
        );
    }

    #[test]
    fn effective_max_connections_zero_maps_to_default() {
        assert_eq!(
            effective_max_connections_for(0),
            DEFAULT_MAX_CONNECTIONS as usize
        );
        assert_eq!(effective_max_connections_for(0), 32);
        assert_eq!(effective_max_connections_for(7), 7);
        assert_eq!(effective_max_connections_for(100), 100);
    }

    #[test]
    fn dial_peer_with_fallback_keeps_explicit_addr_on_other_peer_exact_addr() {
        let sa = |s: &str| s.parse::<SocketAddr>().unwrap();
        let explicit = sa("203.0.113.7:5483");
        let exact: std::collections::HashSet<SocketAddr> = [explicit].into_iter().collect();
        let relay_ips = std::collections::HashSet::new();
        let out = fallback_dial_candidates(&[explicit], &[], &exact, &relay_ips);
        assert_eq!(out, vec![explicit]);
    }

    #[test]
    fn dial_peer_with_fallback_keeps_same_nat_cached_addr_for_non_relay_peer() {
        let sa = |s: &str| s.parse::<SocketAddr>().unwrap();
        let other_peer = sa("192.168.1.10:5483");
        let lan_cached = sa("192.168.1.10:6000");
        let cgnat_cached = sa("100.64.1.2:5483");
        let exact: std::collections::HashSet<SocketAddr> =
            [other_peer, sa("100.64.1.2:7000")].into_iter().collect();
        let relay_ips = std::collections::HashSet::new();
        let out = fallback_dial_candidates(&[], &[lan_cached, cgnat_cached], &exact, &relay_ips);
        assert_eq!(out, vec![lan_cached, cgnat_cached]);
    }

    #[test]
    fn dial_peer_with_fallback_strips_cached_relay_ephemeral_port() {
        let sa = |s: &str| s.parse::<SocketAddr>().unwrap();
        let relay_main = sa("198.51.100.1:5483");
        let relay_ephemeral = sa("198.51.100.1:41234");
        let real = sa("203.0.113.9:5483");
        let exact: std::collections::HashSet<SocketAddr> = [relay_main].into_iter().collect();
        let relay_ips: std::collections::HashSet<std::net::IpAddr> =
            [relay_main.ip()].into_iter().collect();
        let out = fallback_dial_candidates(
            &[],
            &[relay_main, relay_ephemeral, real],
            &exact,
            &relay_ips,
        );
        assert_eq!(out, vec![real]);

        let only_relay = fallback_dial_candidates(&[], &[relay_ephemeral], &exact, &relay_ips);
        assert_eq!(only_relay, vec![relay_ephemeral]);
    }

    #[test]
    fn feeler_should_run_respects_offline_default_max_and_headroom() {
        assert!(!feeler_should_run(0, 0), "offline node must skip feeler");
        assert!(!feeler_should_run(0, 32), "offline node must skip feeler");
        assert!(
            feeler_should_run(1, 0),
            "configured_max == 0 must map to DEFAULT_MAX_CONNECTIONS"
        );
        assert!(feeler_should_run(
            (DEFAULT_MAX_CONNECTIONS as usize).saturating_sub(3),
            0
        ));
        assert!(!feeler_should_run(
            (DEFAULT_MAX_CONNECTIONS as usize).saturating_sub(2),
            0
        ));
        assert!(feeler_should_run(7, 10));
        assert!(!feeler_should_run(8, 10));
    }
}

#[cfg(test)]
mod merge_peer_tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use ant_quic::bootstrap_cache::PeerSource;

    fn peer(byte: u8) -> AntPeerId {
        ant_quic::PeerId([byte; 32])
    }

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(1, 2, 3, 4)),
            port,
        )
    }

    fn v6_addr(port: u16) -> SocketAddr {
        SocketAddr::new(
            std::net::IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            port,
        )
    }

    async fn open_cache() -> ant_quic::BootstrapCache {
        let dir = tempfile::tempdir().unwrap();
        let cfg = ant_quic::BootstrapCacheConfig::builder()
            .cache_dir(dir.path().join("peers"))
            .min_peers_to_save(0)
            .persist(false)
            .build();
        ant_quic::BootstrapCache::open(cfg).await.unwrap()
    }

    #[tokio::test]
    async fn connection_moves_newest_to_front() {
        let cache = open_cache().await;
        let pid = peer(1);
        merge_peer_addresses_in_cache(
            &cache,
            pid,
            vec![addr(1000), addr(1001)],
            PeerSource::Connection,
        )
        .await;
        let p = cache.get_peer(&pid).await.unwrap();
        assert_eq!(p.addresses[0], addr(1000));

        merge_peer_addresses_in_cache(&cache, pid, vec![addr(2000)], PeerSource::Connection).await;
        let p = cache.get_peer(&pid).await.unwrap();
        assert_eq!(p.addresses[0], addr(2000));
        assert!(p.addresses.contains(&addr(1000)));
        assert!(p.addresses.contains(&addr(1001)));
    }

    #[tokio::test]
    async fn connection_caps_at_10() {
        let cache = open_cache().await;
        let pid = peer(2);
        let addrs: Vec<SocketAddr> = (0..12).map(|i| addr(3000 + i)).collect();
        merge_peer_addresses_in_cache(&cache, pid, addrs, PeerSource::Connection).await;
        let p = cache.get_peer(&pid).await.unwrap();
        assert!(p.addresses.len() <= MAX_CACHE_ADDRESSES);
    }

    #[tokio::test]
    async fn merge_hint_respects_sub_cap() {
        let cache = open_cache().await;
        let pid = peer(3);
        let addrs: Vec<SocketAddr> = (0..10).map(|i| addr(4000 + i)).collect();
        merge_peer_addresses_in_cache(&cache, pid, addrs, PeerSource::Merge).await;
        let p = cache.get_peer(&pid).await.unwrap();
        assert!(p.addresses.len() <= MAX_HINT_ADDRESSES);
    }

    #[tokio::test]
    async fn merge_does_not_bump_last_seen() {
        let cache = open_cache().await;
        let pid = peer(4);
        merge_peer_addresses_in_cache(&cache, pid, vec![addr(5000)], PeerSource::Connection).await;
        let p1 = cache.get_peer(&pid).await.unwrap();
        let ts1 = p1.last_seen;

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        merge_peer_addresses_in_cache(&cache, pid, vec![addr(5001)], PeerSource::Merge).await;
        let p2 = cache.get_peer(&pid).await.unwrap();
        assert_eq!(p2.last_seen, ts1, "Merge must not bump last_seen");
        assert!(p2.addresses.contains(&addr(5001)));
    }

    #[tokio::test]
    async fn merge_preserves_stats_and_token() {
        let cache = open_cache().await;
        let pid = peer(5);
        merge_peer_addresses_in_cache(&cache, pid, vec![addr(6000)], PeerSource::Connection).await;
        {
            let mut p = cache.get_peer(&pid).await.unwrap();
            p.stats.success_count = 42;
            p.stats.failure_count = 7;
            p.token = Some(vec![0xAB, 0xCD]);
            cache.upsert(p).await;
        }

        merge_peer_addresses_in_cache(&cache, pid, vec![addr(6001)], PeerSource::Connection).await;
        let p = cache.get_peer(&pid).await.unwrap();
        assert_eq!(p.stats.success_count, 42);
        assert_eq!(p.stats.failure_count, 7);
        assert_eq!(p.token, Some(vec![0xAB, 0xCD]));
    }

    #[tokio::test]
    async fn dual_stack_accumulates() {
        let cache = open_cache().await;
        let pid = peer(6);
        merge_peer_addresses_in_cache(&cache, pid, vec![addr(7000)], PeerSource::Connection).await;
        merge_peer_addresses_in_cache(&cache, pid, vec![v6_addr(7000)], PeerSource::Connection)
            .await;
        let p = cache.get_peer(&pid).await.unwrap();
        assert!(p.addresses.contains(&addr(7000)));
        assert!(p.addresses.contains(&v6_addr(7000)));
    }

    #[tokio::test]
    async fn new_row_merge_capped() {
        let cache = open_cache().await;
        let pid = peer(7);
        let addrs: Vec<SocketAddr> = (0..20).map(|i| addr(8000 + i)).collect();
        merge_peer_addresses_in_cache(&cache, pid, addrs, PeerSource::Merge).await;
        let p = cache.get_peer(&pid).await.unwrap();
        assert!(p.addresses.len() <= MAX_HINT_ADDRESSES);
    }

    #[tokio::test]
    async fn merge_preserves_reachability_and_relay_capabilities() {
        let cache = open_cache().await;
        let pid = peer(8);
        let direct_v4: SocketAddr = "203.0.113.8:443".parse().unwrap();
        cache.observe_direct_reachability(pid, direct_v4).await;
        let before = cache.get_peer(&pid).await.unwrap();
        assert!(before.capabilities.supports_relay);
        assert!(before.capabilities.supports_coordination);
        assert!(!before.capabilities.reachable_addresses.is_empty());

        merge_peer_addresses_in_cache(&cache, pid, vec![v6_addr(443)], PeerSource::Merge).await;
        merge_peer_addresses_in_cache(&cache, pid, vec![direct_v4], PeerSource::Connection).await;

        let after = cache.get_peer(&pid).await.unwrap();
        assert!(after.capabilities.supports_relay);
        assert!(after.capabilities.supports_coordination);
        assert!(!after.capabilities.reachable_addresses.is_empty());
        assert!(after.addresses.contains(&direct_v4));
        assert!(after.addresses.contains(&v6_addr(443)));
    }

    #[tokio::test]
    async fn connection_upgrades_merge_source() {
        let cache = open_cache().await;
        let pid = peer(9);
        merge_peer_addresses_in_cache(&cache, pid, vec![addr(9000)], PeerSource::Merge).await;
        assert_eq!(
            cache.get_peer(&pid).await.unwrap().source,
            PeerSource::Merge
        );
        merge_peer_addresses_in_cache(&cache, pid, vec![addr(9001)], PeerSource::Connection).await;
        assert_eq!(
            cache.get_peer(&pid).await.unwrap().source,
            PeerSource::Connection
        );
    }

    #[tokio::test]
    async fn connect_cached_peer_sibling_fallback_rejects_impostor_and_reaches_target() {
        let a_fake_allowlist: std::collections::HashSet<[u8; 32]> =
            std::iter::once([0xFFu8; 32]).collect();
        let config_a = NetworkConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            bootstrap_nodes: Vec::new(),
            inbound_allowlist: a_fake_allowlist,
            mdns_enabled: false,
            ..NetworkConfig::default()
        };
        let config_impostor = NetworkConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            bootstrap_nodes: Vec::new(),
            mdns_enabled: false,
            ..NetworkConfig::default()
        };
        let config_target = NetworkConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            bootstrap_nodes: Vec::new(),
            mdns_enabled: false,
            ..NetworkConfig::default()
        };

        let cache_dir_a = tempfile::tempdir().unwrap();
        let cache_config_a = ant_quic::BootstrapCacheConfig::builder()
            .cache_dir(cache_dir_a.path().join("peers"))
            .min_peers_to_save(0)
            .persist(false)
            .build();

        let node_a = NetworkNode::new(config_a, Some(cache_config_a), None)
            .await
            .unwrap();
        let impostor = NetworkNode::new(config_impostor, None, None).await.unwrap();
        let target = NetworkNode::new(config_target, None, None).await.unwrap();

        let impostor_addr: SocketAddr =
            format!("127.0.0.1:{}", impostor.bound_addr().await.unwrap().port())
                .parse()
                .unwrap();
        let target_addr: SocketAddr =
            format!("127.0.0.1:{}", target.bound_addr().await.unwrap().port())
                .parse()
                .unwrap();
        let target_id = target.peer_id();
        let impostor_id = impostor.peer_id();

        // Populate cache for target with [impostor_addr, target_addr]: the
        // first address belongs to a different peer identity.
        let bc = node_a.bootstrap_cache().unwrap();
        merge_peer_addresses_in_cache(
            &bc,
            target_id,
            vec![impostor_addr, target_addr],
            PeerSource::Connection,
        )
        .await;

        let selected = node_a
            .connect_cached_peer(target_id)
            .await
            .expect("sibling fallback must reach valid target address");
        assert_eq!(selected, target_addr);
        assert!(node_a.is_connected(&target_id).await);
        assert!(
            !node_a.is_connected(&impostor_id).await,
            "impostor from stale first address must not remain connected"
        );

        let _ = node_a.shutdown().await;
        let _ = impostor.shutdown().await;
        let _ = target.shutdown().await;
    }

    #[tokio::test]
    async fn merge_noop_does_not_overwrite_row() {
        let cache = open_cache().await;
        let pid = peer(10);
        let initial: Vec<SocketAddr> = (0..MAX_HINT_ADDRESSES as u16)
            .map(|i| addr(9100 + i))
            .collect();
        merge_peer_addresses_in_cache(&cache, pid, initial.clone(), PeerSource::Merge).await;
        let before = cache.get_peer(&pid).await.unwrap();
        assert_eq!(before.addresses.len(), MAX_HINT_ADDRESSES);

        // Re-merging an already-known address and merging a 7th address past
        // the hint cap must both be no-ops leaving the row unchanged.
        merge_peer_addresses_in_cache(&cache, pid, vec![initial[0]], PeerSource::Merge).await;
        merge_peer_addresses_in_cache(&cache, pid, vec![addr(9999)], PeerSource::Merge).await;
        let after = cache.get_peer(&pid).await.unwrap();
        assert_eq!(after.addresses, before.addresses);
        assert_eq!(after.last_seen, before.last_seen);
        assert_eq!(after.source, before.source);
    }

    #[tokio::test]
    async fn feeler_probe_disconnect_allows_immediate_outbound_and_inbound_reconnect() {
        let node_a = NetworkNode::new(
            NetworkConfig {
                bind_addr: Some("127.0.0.1:0".parse().unwrap()),
                bootstrap_nodes: Vec::new(),
                mdns_enabled: false,
                ..NetworkConfig::default()
            },
            None,
            None,
        )
        .await
        .unwrap();
        let node_b = NetworkNode::new(
            NetworkConfig {
                bind_addr: Some("127.0.0.1:0".parse().unwrap()),
                bootstrap_nodes: Vec::new(),
                mdns_enabled: false,
                ..NetworkConfig::default()
            },
            None,
            None,
        )
        .await
        .unwrap();

        let a_addr: SocketAddr = format!("127.0.0.1:{}", node_a.bound_addr().await.unwrap().port())
            .parse()
            .unwrap();
        let b_addr: SocketAddr = format!("127.0.0.1:{}", node_b.bound_addr().await.unwrap().port())
            .parse()
            .unwrap();
        let a_id = node_a.peer_id();
        let b_id = node_b.peer_id();

        // Simulate a feeler probe from A -> B followed by disconnect_feeler_probe.
        let (dialed_addr, connected_id) = node_a
            .connect_peer_with_addrs(b_id, vec![b_addr])
            .await
            .expect("initial feeler probe dial must succeed");
        assert_eq!(dialed_addr, b_addr);
        assert_eq!(connected_id, b_id);

        node_a
            .disconnect_feeler_probe(&b_id)
            .await
            .expect("disconnect_feeler_probe must succeed");

        assert!(
            !node_a.is_reconnect_suppressed(b_id.0),
            "feeler probe close must NOT write a reconnect-suppression tombstone"
        );
        assert!(
            node_a.is_feeler_probe_close(b_id.0),
            "feeler close marker must be set for disconnect watchers"
        );
        assert!(
            node_a.is_feeler_probe_close(b_id.0),
            "feeler close marker must remain readable by multiple watchers"
        );

        // Immediate outbound demand dial A -> B must succeed without any 120s blackout.
        let redialed = node_a
            .connect_addr(b_addr)
            .await
            .expect("immediate outbound demand dial after feeler probe must succeed");
        assert_eq!(redialed, b_id);
        assert!(
            !node_a.is_feeler_probe_close(b_id.0),
            "outbound reconnect must clear the feeler close marker"
        );

        // Close via feeler probe again and verify an immediate INBOUND dial B -> A succeeds.
        node_a
            .disconnect_feeler_probe(&b_id)
            .await
            .expect("second disconnect_feeler_probe must succeed");
        assert!(
            node_a.is_feeler_probe_close(b_id.0),
            "second feeler close marker must be set"
        );
        let _ = node_b.disconnect(&a_id).await;
        tokio::time::sleep(Duration::from_millis(50)).await;

        let inbound = node_b
            .connect_addr(a_addr)
            .await
            .expect("immediate inbound connection after feeler probe must succeed");
        assert_eq!(inbound, a_id);
        tokio::time::timeout(Duration::from_secs(5), async {
            while node_a.is_feeler_probe_close(b_id.0) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("inbound reconnect must clear the feeler close marker");
        assert!(
            !node_a.is_reconnect_suppressed(b_id.0),
            "inbound peer must remain unsuppressed"
        );

        let _ = node_a.shutdown().await;
        let _ = node_b.shutdown().await;
    }

    #[tokio::test]
    async fn merge_peer_hint_flood_enforces_netgroup_cap_and_protects_tried() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = ant_quic::BootstrapCacheConfig::builder()
            .cache_dir(dir.path().join("peers"))
            .max_peers(10)
            .max_peers_per_netgroup(2)
            .min_peers_to_save(1)
            .persist(false)
            .build();
        let cache = ant_quic::BootstrapCache::open(cfg).await.unwrap();

        // Populate 10 Tried (outbound-verified direct) peers.
        for i in 1..=10u8 {
            let a: SocketAddr = format!("203.0.113.{i}:443").parse().unwrap();
            cache.observe_direct_reachability(peer(i), a).await;
        }
        assert_eq!(cache.peer_count().await, 10);

        // Flood 40 unverified gossip/presence hints from a single /16 via
        // merge_peer_addresses_in_cache(PeerSource::Merge): none may evict a
        // Tried peer.
        for i in 50..90u8 {
            let a: SocketAddr = format!("198.51.100.{i}:5483").parse().unwrap();
            merge_peer_addresses_in_cache(&cache, peer(i), vec![a], PeerSource::Merge).await;
        }
        assert_eq!(cache.peer_count().await, 10);
        for i in 1..=10u8 {
            let p = cache.get_peer(&peer(i)).await.expect("Tried peer survived");
            assert!(p.is_verified_tried());
        }
    }

    /// End-to-end seedless-restart soak test (Wave B):
    /// 1. Three local loopback nodes (`seed`, `peer_b`, `node_c`) start; `node_c`
    ///    uses a persistent BLAKE3 v2 `BootstrapCache` on disk.
    /// 2. `node_c` connects to `peer_b`, saves its cache to disk, and absorbs a
    ///    burst of unverified gossip/presence hints (`PeerSource::Merge`) without
    ///    losing `peer_b`'s verified reachability or addresses.
    /// 3. `seed` and `node_c` BOTH shut down completely.
    /// 4. Across 3 consecutive cold restarts with `bootstrap_nodes = []` (ZERO
    ///    hardcoded seeds!), `node_c` reloads `peer_b` from the persisted BLAKE3
    ///    v2 cache and reconnects directly to `peer_b`.
    #[tokio::test]
    async fn bootstrap_cache_seedless_restart_soak() {
        let cache_dir = tempfile::tempdir().unwrap();
        let peers_dir = cache_dir.path().join("peers");

        let seed = NetworkNode::new(
            NetworkConfig {
                bind_addr: Some("127.0.0.1:0".parse().unwrap()),
                bootstrap_nodes: Vec::new(),
                mdns_enabled: false,
                ..NetworkConfig::default()
            },
            None,
            None,
        )
        .await
        .unwrap();
        let peer_b = NetworkNode::new(
            NetworkConfig {
                bind_addr: Some("127.0.0.1:0".parse().unwrap()),
                bootstrap_nodes: Vec::new(),
                mdns_enabled: false,
                ..NetworkConfig::default()
            },
            None,
            None,
        )
        .await
        .unwrap();

        let seed_addr: SocketAddr =
            format!("127.0.0.1:{}", seed.bound_addr().await.unwrap().port())
                .parse()
                .unwrap();
        let peer_b_addr: SocketAddr =
            format!("127.0.0.1:{}", peer_b.bound_addr().await.unwrap().port())
                .parse()
                .unwrap();
        let peer_b_id = peer_b.peer_id();

        let make_cache_cfg = || {
            ant_quic::BootstrapCacheConfig::builder()
                .cache_dir(&peers_dir)
                .min_peers_to_save(1)
                .persist(true)
                .build()
        };

        // Initial run: node_c joins via seed + connects to peer_b, absorbs a
        // gossip/presence hint burst, and persists its BLAKE3 v2 cache.
        {
            let node_c = NetworkNode::new(
                NetworkConfig {
                    bind_addr: Some("127.0.0.1:0".parse().unwrap()),
                    bootstrap_nodes: vec![seed_addr],
                    mdns_enabled: false,
                    relay_forward_mode: ant_quic::masque::RelayForwardMode::Hybrid,
                    auto_migrate: true,
                    standby_relay_failover: true,
                    nat64_synthesis: false,
                    ..NetworkConfig::default()
                },
                Some(make_cache_cfg()),
                None,
            )
            .await
            .unwrap();

            let connected_seed = node_c.connect_addr(seed_addr).await.unwrap();
            assert_eq!(connected_seed, seed.peer_id());
            let connected_b = node_c.connect_addr(peer_b_addr).await.unwrap();
            assert_eq!(connected_b, peer_b_id);

            let bc = node_c.bootstrap_cache().unwrap();
            // Flood 40 hints from a single /16 — eclipse cap must bound them
            // and never clobber peer_b.
            for i in 100..140u8 {
                let hint_addr: SocketAddr = format!("198.51.100.{i}:5483").parse().unwrap();
                merge_peer_addresses_in_cache(&bc, peer(i), vec![hint_addr], PeerSource::Merge)
                    .await;
            }
            bc.save().await.expect("persist BLAKE3 v2 cache");
            let _ = node_c.shutdown().await;
        }

        // Kill the seed completely — future restarts have ZERO bootstrap nodes.
        let _ = seed.shutdown().await;

        // Confirm on-disk cache is BLAKE3 v2 format.
        let cache_json =
            std::fs::read_to_string(peers_dir.join("bootstrap_cache.json")).expect("cache on disk");
        let parsed: serde_json::Value = serde_json::from_str(&cache_json).expect("valid json");
        assert_eq!(parsed["version"], 2, "persisted cache must be BLAKE3 v2");

        // Three consecutive seedless restarts with bootstrap_nodes = [].
        for cycle in 0..3 {
            let node_c = NetworkNode::new(
                NetworkConfig {
                    bind_addr: Some("127.0.0.1:0".parse().unwrap()),
                    bootstrap_nodes: Vec::new(),
                    mdns_enabled: false,
                    ..NetworkConfig::default()
                },
                Some(make_cache_cfg()),
                None,
            )
            .await
            .unwrap();

            let bc = node_c.bootstrap_cache().unwrap();
            assert!(
                bc.contains(&peer_b_id).await,
                "cycle {cycle}: peer_b must reload from persisted BLAKE3 v2 cache"
            );
            let dialed = node_c
                .connect_cached_peer(peer_b_id)
                .await
                .unwrap_or_else(|e| {
                    panic!("cycle {cycle}: seedless reconnect to peer_b failed: {e}")
                });
            assert_eq!(dialed, peer_b_addr);
            assert!(node_c.is_connected(&peer_b_id).await);

            // Re-persist cleanly after each cycle.
            bc.save().await.expect("re-persist v2 cache");
            let _ = node_c.shutdown().await;
            let _ = peer_b.disconnect(&node_c.peer_id()).await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        let _ = peer_b.shutdown().await;
    }

    #[tokio::test]
    async fn record_relay_public_addr_normalizes_and_notifies_only_on_change() {
        let slot = Mutex::new(None);
        let notify = tokio::sync::Notify::new();

        let mapped: SocketAddr = "[::ffff:198.52.3.10]:38454".parse().unwrap();
        let canonical: SocketAddr = "198.52.3.10:38454".parse().unwrap();
        assert!(NetworkNode::record_relay_public_addr(
            &slot, &notify, mapped
        ));
        assert_eq!(*slot.lock().unwrap(), Some(canonical));
        notify.notified().await;

        assert!(!NetworkNode::record_relay_public_addr(
            &slot, &notify, canonical
        ));
        assert!(
            tokio::time::timeout(Duration::from_millis(20), notify.notified())
                .await
                .is_err(),
            "unchanged relay address must not spuriously re-notify"
        );

        let updated: SocketAddr = "198.52.3.10:39000".parse().unwrap();
        assert!(NetworkNode::record_relay_public_addr(
            &slot, &notify, updated
        ));
        assert_eq!(*slot.lock().unwrap(), Some(updated));
        notify.notified().await;

        assert_eq!(
            NetworkNode::resolve_active_relay_public_addr(&slot, &notify, false, &[updated.ip()]),
            Some(updated)
        );
        // NAT64 well-known prefix embedding 198.52.3.10 (0xc634:030a) matches the IPv4 relay host.
        let nat64_relay_ip: std::net::IpAddr = "64:ff9b::c634:30a".parse().unwrap();
        assert_eq!(
            NetworkNode::resolve_active_relay_public_addr(&slot, &notify, false, &[nat64_relay_ip]),
            Some(updated)
        );
        // Temporary global direct reachability suppresses advertising WITHOUT
        // clearing the slot, so the relay resumes once direct evidence expires.
        assert_eq!(
            NetworkNode::resolve_active_relay_public_addr(&slot, &notify, true, &[updated.ip()]),
            None
        );
        assert_eq!(
            *slot.lock().unwrap(),
            Some(updated),
            "direct reachability suppression must not clear the cached relay slot"
        );
        assert_eq!(
            NetworkNode::resolve_active_relay_public_addr(&slot, &notify, false, &[updated.ip()]),
            Some(updated),
            "relay address must resume advertising when direct reachability expires"
        );
        // Disconnecting from the relay host DOES clear the slot and notify.
        assert_eq!(
            NetworkNode::resolve_active_relay_public_addr(
                &slot,
                &notify,
                false,
                &["198.52.9.10".parse().unwrap()]
            ),
            None
        );
        assert_eq!(*slot.lock().unwrap(), None);
        notify.notified().await;
        assert_eq!(NetworkNode::clear_relay_public_addr(&slot, &notify), None);
    }

    /// #2595: connected peers are not redialled, and dead peers wait out a
    /// durable backoff.
    mod dial_discipline_tests {
        use super::*;
        use saorsa_gossip_transport::GossipTransport;

        async fn node_at(
            plane: &str,
            host: u8,
            cache_dir: Option<&std::path::Path>,
        ) -> NetworkNode {
            let config = NetworkConfig {
                bind_addr: Some(addr_of(host)),
                network_id: Some(plane.to_string()),
                bootstrap_nodes: Vec::new(),
                mdns_enabled: false,
                port_mapping_enabled: false,
                ..NetworkConfig::default()
            };
            let cache = cache_dir.map(|dir| {
                ant_quic::BootstrapCacheConfig::builder()
                    .cache_dir(dir)
                    .build()
            });
            NetworkNode::new(config, cache, None).await.unwrap()
        }

        fn addr_of(host: u8) -> SocketAddr {
            SocketAddr::from(([198, 18, 0, host], 5483))
        }

        /// Put `peer` in backoff: one failure, old enough that the first
        /// retry window has closed.
        fn hold_peer(node: &NetworkNode, peer: &AntPeerId) {
            let failed_at = crate::dm::now_unix_ms() - 46_000;
            node.dead_peer_backoff
                .record_failure(peer.0, failed_at, false, 1.0);
            assert!(node.dead_peer_hold(&peer.0).is_some());
        }

        #[tokio::test(flavor = "current_thread", start_paused = true)]
        async fn connected_peer_dials_are_skipped_and_name_the_caller() {
            let plane = "dial-guard-connected";
            sim::register(plane, &sim::SimFabric::new(259_501));
            let alice = node_at(plane, 1, None).await;
            let bob = node_at(plane, 2, None).await;
            let bob_peer = bob.peer_id();

            alice.connect_peer(bob_peer).await.unwrap_err();
            alice
                .connect_peer_with_addrs(bob_peer, vec![addr_of(2)])
                .await
                .unwrap();
            let dials = alice.peer_dial_executions_for_test();
            assert!(
                alice.connected_dial_skips().is_empty(),
                "a needed dial is not a skip"
            );

            let line = line!() + 1;
            alice.connect_peer(bob_peer).await.unwrap();
            for _ in 0..2 {
                let dialled = alice
                    .connect_peer_with_addrs(bob_peer, vec![addr_of(2)])
                    .await;
                assert_eq!(dialled.unwrap(), (addr_of(2), bob_peer));
            }
            let direct = alice
                .connect_peer_with_addrs_with_method(bob_peer, vec![addr_of(2)], true)
                .await;
            assert_eq!(direct.unwrap().1, bob_peer);
            let cached = alice.connect_cached_peer(bob_peer).await;
            assert_eq!(cached.unwrap(), addr_of(2));
            assert_eq!(alice.connect_addr(addr_of(2)).await.unwrap(), bob_peer);
            GossipTransport::dial(&alice, ant_to_gossip_peer_id(&bob_peer), addr_of(2))
                .await
                .unwrap();

            assert_eq!(alice.peer_dial_executions_for_test(), dials);
            let skips = alice.connected_dial_skips();
            assert_eq!(
                skips.get(&format!("peer@{}:{line}", file!())),
                Some(&1),
                "{skips:?}"
            );
            for (origin, expected) in [
                ("peer@", 1),
                ("peer_with_addrs@", 2),
                ("peer_direct_only@", 1),
                ("cached_peer@", 1),
                ("manual@", 1),
                ("eager_set@", 1),
            ] {
                let count: u64 = skips
                    .iter()
                    .filter(|(caller, _)| caller.starts_with(origin))
                    .map(|(_, count)| count)
                    .sum();
                assert_eq!(count, expected, "{origin} in {skips:?}");
            }

            alice.disconnect(&bob_peer).await.unwrap();
            alice
                .connect_peer_with_addrs(bob_peer, vec![addr_of(2)])
                .await
                .unwrap();
            assert_eq!(
                alice.peer_dial_executions_for_test(),
                dials + 1,
                "a dropped peer is dialled again"
            );
            alice.try_shutdown().await.unwrap();
            bob.try_shutdown().await.unwrap();
        }

        #[tokio::test(flavor = "current_thread", start_paused = true)]
        async fn held_peer_blocks_background_redials_but_not_demand_dials() {
            let plane = "dial-guard-held";
            sim::register(plane, &sim::SimFabric::new(259_502));
            let alice = node_at(plane, 1, None).await;
            let bob = node_at(plane, 2, None).await;
            let carol = node_at(plane, 3, None).await;
            let bob_peer = bob.peer_id();
            alice.connect_addr(addr_of(3)).await.unwrap();
            hold_peer(&alice, &bob_peer);

            assert_eq!(
                alice.one_sided_repair_backoff_remaining(bob_peer.0),
                Some(Duration::ZERO),
                "schedulers skip the peer and do not sleep on their slot"
            );
            assert!(alice.is_seed_link_shed(bob_peer.0));
            alice.connect_cached_peer(bob_peer).await.unwrap_err();
            GossipTransport::dial(&alice, ant_to_gossip_peer_id(&bob_peer), addr_of(2))
                .await
                .unwrap_err();
            assert_eq!(alice.peer_dial_executions_for_test(), 0);

            alice
                .connect_peer_with_addrs(bob_peer, vec![addr_of(2)])
                .await
                .unwrap();
            assert_eq!(alice.peer_dial_executions_for_test(), 1);
            assert_eq!(alice.dead_peer_backoff.failures(&bob_peer.0), None);
            assert_eq!(alice.one_sided_repair_backoff_remaining(bob_peer.0), None);
            assert!(!alice.is_seed_link_shed(bob_peer.0));
            for node in [alice, bob, carol] {
                node.try_shutdown().await.unwrap();
            }
        }

        /// A node with no connection may still try every cached peer.
        #[tokio::test(flavor = "current_thread", start_paused = true)]
        async fn isolated_node_still_dials_held_peers() {
            let plane = "dial-guard-isolated";
            sim::register(plane, &sim::SimFabric::new(259_503));
            let alice = node_at(plane, 1, None).await;
            let bob = node_at(plane, 2, None).await;
            let bob_peer = bob.peer_id();
            hold_peer(&alice, &bob_peer);
            GossipTransport::dial(&alice, ant_to_gossip_peer_id(&bob_peer), addr_of(2))
                .await
                .unwrap();
            assert!(alice.is_connected(&bob_peer).await);
            alice.try_shutdown().await.unwrap();
            bob.try_shutdown().await.unwrap();
        }

        /// Seven failed episodes, the last one just past its episode window:
        /// the hold is close to one hour.
        fn hold_peer_for_an_hour(node: &NetworkNode, peer: &AntPeerId) {
            let last = crate::dm::now_unix_ms() - 46_000;
            for episodes_ago in (0..7).rev() {
                node.dead_peer_backoff.record_failure(
                    peer.0,
                    last - episodes_ago * 2 * 3_600_000,
                    false,
                    0.5,
                );
            }
            let hold = node.dead_peer_hold(&peer.0).unwrap();
            assert!(hold > Duration::from_secs(3000), "{hold:?}");
        }

        /// Run the production reconnect ladder for `peer` and return how many
        /// dials it made.
        async fn ladder_dials(node: &Arc<NetworkNode>, peer: AntPeerId, addr: SocketAddr) -> usize {
            let before = node.peer_dial_executions_for_test();
            let machine = crate::network::tests::discovered_for_reconnect(peer.0, addr);
            let cache = HashMap::from([(crate::identity::MachineId(peer.0), machine)]);
            let token = tokio_util::sync::CancellationToken::new();
            crate::schedule_reconnect(
                Arc::clone(node),
                Arc::new(tokio::sync::RwLock::new(cache)),
                token.clone(),
                peer.0,
                Arc::new(Mutex::new(HashMap::new())),
                crate::DialClaims::default(),
                Arc::new(crate::connect::ReconnectDiagnostics::new()),
                crate::ReconnectClassifyContext::default(),
            );
            tokio::time::sleep(Duration::from_secs(45)).await;
            token.cancel();
            node.peer_dial_executions_for_test() - before
        }

        /// The hooks must see the isolation at once: a `Closed` watcher asks
        /// them as soon as the last link drops, and it does not ask again.
        #[tokio::test(flavor = "current_thread", start_paused = true)]
        async fn scheduler_hooks_hold_only_while_connected() {
            let plane = "dial-guard-hooks";
            sim::register(plane, &sim::SimFabric::new(259_506));
            let alice = Arc::new(node_at(plane, 1, None).await);
            let bob = node_at(plane, 2, None).await;
            let carol = node_at(plane, 3, None).await;
            let bob_peer = bob.peer_id();
            hold_peer_for_an_hour(&alice, &bob_peer);
            assert_eq!(alice.one_sided_repair_backoff_remaining(bob_peer.0), None);
            assert!(!alice.is_seed_link_shed(bob_peer.0));

            alice.connect_addr(addr_of(3)).await.unwrap();
            assert_eq!(
                alice.one_sided_repair_backoff_remaining(bob_peer.0),
                Some(Duration::ZERO)
            );
            assert!(alice.is_seed_link_shed(bob_peer.0));
            assert_eq!(ladder_dials(&alice, bob_peer, addr_of(2)).await, 0);
            assert!(!alice.is_connected(&bob_peer).await);

            let node = alice.node.read().await.as_ref().cloned().unwrap();
            node.disconnect(&carol.peer_id()).await.unwrap();
            assert_eq!(alice.one_sided_repair_backoff_remaining(bob_peer.0), None);
            assert!(!alice.is_seed_link_shed(bob_peer.0));
            assert_eq!(ladder_dials(&alice, bob_peer, addr_of(2)).await, 1);
            assert!(alice.is_connected(&bob_peer).await);
            alice.try_shutdown().await.unwrap();
            bob.try_shutdown().await.unwrap();
            carol.try_shutdown().await.unwrap();
        }

        /// A link another peer opened to us also ends the isolation.
        #[tokio::test(flavor = "current_thread", start_paused = true)]
        async fn inbound_link_ends_the_isolation() {
            let plane = "dial-guard-inbound-link";
            sim::register(plane, &sim::SimFabric::new(259_507));
            let alice = node_at(plane, 1, None).await;
            let carol = node_at(plane, 3, None).await;
            let dead = ant_quic::PeerId([77; 32]);
            hold_peer_for_an_hour(&alice, &dead);
            assert!(!alice.is_seed_link_shed(dead.0));
            carol.connect_addr(addr_of(1)).await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(alice.is_seed_link_shed(dead.0));
            carol.try_shutdown().await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(!alice.is_seed_link_shed(dead.0));
            alice.try_shutdown().await.unwrap();
        }

        #[tokio::test(flavor = "current_thread", start_paused = true)]
        async fn suppressed_peer_is_not_a_skipped_dial() {
            let plane = "dial-guard-suppressed";
            sim::register(plane, &sim::SimFabric::new(259_508));
            let alice = node_at(plane, 1, None).await;
            let bob = node_at(plane, 2, None).await;
            let bob_peer = bob.peer_id();
            alice.connect_addr(addr_of(2)).await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            hold_peer(&alice, &bob_peer);
            alice.suppress_reconnect(bob_peer.0, DisconnectReason::PolicyRejection);

            alice.connect_addr(addr_of(2)).await.unwrap_err();
            assert_eq!(alice.connected_dial_skips(), BTreeMap::new());
            assert_eq!(alice.dead_peer_backoff.failures(&bob_peer.0), Some(1));

            // The refused peer dialling back in does not end it either.
            bob.connect_addr(addr_of(1)).await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(alice.dead_peer_backoff.failures(&bob_peer.0), Some(1));
            alice.try_shutdown().await.unwrap();
            bob.try_shutdown().await.unwrap();
        }

        #[tokio::test(flavor = "current_thread", start_paused = true)]
        async fn seed_pin_mismatch_is_not_a_skipped_dial() {
            const PINS: [SeedPeerPin; 1] = [SeedPeerPin {
                addr: "198.18.0.2:5483",
                expected_peer_ids: &[&[0xAB; 32]],
            }];
            for (seed, seam) in (259_510..).zip(["address", "peer", "cached", "eager"]) {
                let plane = format!("dial-guard-pin-{seam}");
                sim::register(&plane, &sim::SimFabric::new(seed));
                let alice = node_at(&plane, 1, None).await;
                let bob = node_at(&plane, 2, None).await;
                let bob_peer = bob.peer_id();
                alice.connect_addr(addr_of(2)).await.unwrap();
                tokio::time::sleep(Duration::from_millis(100)).await;
                hold_peer(&alice, &bob_peer);

                let pins = TestPinTableGuard::set(&PINS);
                let refused = match seam {
                    "address" => alice.connect_addr(addr_of(2)).await.is_err(),
                    "peer" => alice.connect_peer(bob_peer).await.is_err(),
                    "cached" => alice.connect_cached_peer(bob_peer).await.is_err(),
                    _ => {
                        let peer = ant_to_gossip_peer_id(&bob_peer);
                        let dial = GossipTransport::dial(&alice, peer, addr_of(2));
                        dial.await.is_err()
                    }
                };
                drop(pins);
                assert!(refused, "{seam}");
                assert_eq!(alice.connected_dial_skips(), BTreeMap::new(), "{seam}");
                let failures = alice.dead_peer_backoff.failures(&bob_peer.0);
                assert_eq!(failures, Some(1), "{seam}");
                alice.try_shutdown().await.unwrap();
                bob.try_shutdown().await.unwrap();
            }
        }

        #[tokio::test(flavor = "current_thread", start_paused = true)]
        async fn relayed_link_does_not_answer_a_direct_only_dial() {
            let plane = "dial-guard-relayed";
            let fabric = sim::SimFabric::new(259_509);
            sim::register(plane, &fabric);
            let alice = node_at(plane, 1, None).await;
            let bob = node_at(plane, 2, None).await;
            let bob_peer = bob.peer_id();
            let relay = ant_quic::TraversalMethod::Relay;
            alice.connect_addr(addr_of(2)).await.unwrap();
            assert!(fabric.set_link_traversal_method(alice.peer_id(), bob_peer, relay));

            // The simulated transport reuses the relayed link, so the dial
            // goes out but must not report that link as a direct one.
            let direct = alice
                .connect_peer_with_addrs_with_method(bob_peer, vec![addr_of(2)], true)
                .await;
            assert!(direct.is_err(), "{direct:?}");
            assert_eq!(alice.peer_dial_executions_for_test(), 1);
            assert_eq!(alice.connected_dial_skips(), BTreeMap::new());

            let any = alice
                .connect_peer_with_addrs_with_method(bob_peer, vec![addr_of(2)], false)
                .await;
            assert_eq!(any.unwrap(), (addr_of(2), bob_peer, relay));
            assert_eq!(alice.peer_dial_executions_for_test(), 1);

            let hole_punch = ant_quic::TraversalMethod::HolePunch;
            assert!(fabric.set_link_traversal_method(alice.peer_id(), bob_peer, hole_punch));
            let direct = alice
                .connect_peer_with_addrs_with_method(bob_peer, vec![addr_of(2)], true)
                .await;
            assert_eq!(direct.unwrap().2, hole_punch);
            assert_eq!(alice.peer_dial_executions_for_test(), 1);
            alice.try_shutdown().await.unwrap();
            bob.try_shutdown().await.unwrap();
        }

        /// A direct-only caller that joins a dial allowed to use a relay makes
        /// its own dial when that one ends on a relay.
        #[tokio::test(flavor = "current_thread", start_paused = true)]
        async fn direct_only_follower_does_not_accept_a_relayed_result() {
            let plane = "dial-guard-relayed-join";
            let fabric = sim::SimFabric::new(259_520);
            sim::register(plane, &fabric);
            let alice = node_at(plane, 1, None).await;
            let bob = node_at(plane, 2, None).await;
            let bob_peer = bob.peer_id();
            let (reached_tx, reached) = tokio::sync::oneshot::channel();
            let (resume, resume_rx) = tokio::sync::oneshot::channel();
            alice
                .peer_dial_pause_for_test
                .lock()
                .unwrap()
                .insert(bob_peer, (reached_tx, resume_rx));
            let dial = |direct_only| {
                let alice = alice.clone();
                tokio::spawn(async move {
                    alice
                        .connect_peer_with_addrs_with_method(
                            bob_peer,
                            vec![addr_of(2)],
                            direct_only,
                        )
                        .await
                })
            };
            let leader = dial(false);
            reached.await.unwrap();
            let follower = dial(true);
            tokio::time::sleep(Duration::from_millis(10)).await;
            bob.connect_addr(addr_of(1)).await.unwrap();
            let relay = ant_quic::TraversalMethod::Relay;
            assert!(fabric.set_link_traversal_method(alice.peer_id(), bob_peer, relay));
            resume.send(()).unwrap();

            assert_eq!(leader.await.unwrap().unwrap().2, relay);
            let direct = follower.await.unwrap();
            assert!(direct.is_err(), "{direct:?}");
            assert_eq!(alice.peer_dial_executions_for_test(), 2);
            alice.try_shutdown().await.unwrap();
            bob.try_shutdown().await.unwrap();
        }

        #[tokio::test(flavor = "current_thread", start_paused = true)]
        async fn inbound_connection_ends_the_backoff() {
            let plane = "dial-guard-inbound";
            sim::register(plane, &sim::SimFabric::new(259_504));
            let alice = node_at(plane, 1, None).await;
            let bob = node_at(plane, 2, None).await;
            let bob_peer = bob.peer_id();
            hold_peer(&alice, &bob_peer);
            bob.connect_addr(addr_of(1)).await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(alice.dead_peer_backoff.failures(&bob_peer.0), None);
            alice.try_shutdown().await.unwrap();
            bob.try_shutdown().await.unwrap();
        }

        #[tokio::test(flavor = "current_thread", start_paused = true)]
        async fn issue2528_require_plane_hello_gates_outbound_dm_and_times_out_without_ban() {
            let plane = "issue2528-strict-timeout";
            let drop_hellos = Arc::new(std::sync::atomic::AtomicBool::new(true));
            let drop_flag = Arc::clone(&drop_hellos);
            let fabric = sim::SimFabric::new(252_801);
            fabric.add_rule(move |write| {
                if drop_flag.load(std::sync::atomic::Ordering::Relaxed)
                    && write.lane.class == sim::LaneClass::PlaneHello
                {
                    sim::Fault::Drop
                } else {
                    sim::Fault::Pass
                }
            });
            sim::register(plane, &fabric);

            let alice_cfg = NetworkConfig {
                bind_addr: Some(addr_of(1)),
                network_id: Some(plane.to_string()),
                require_plane_hello: true,
                bootstrap_nodes: Vec::new(),
                mdns_enabled: false,
                port_mapping_enabled: false,
                ..NetworkConfig::default()
            };
            let alice = NetworkNode::new(alice_cfg, None, None).await.unwrap();
            let bob = node_at(plane, 2, None).await;
            let bob_peer = bob.peer_id();

            alice.connect_addr(addr_of(2)).await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;

            assert!(alice.strict_plane_gate_blocks_direct(&bob_peer));
            let send_err = alice
                .send_direct(&bob_peer, &[0x42; 32], b"blocked")
                .await
                .expect_err("outbound un-acked DM must be gated while Pending");
            assert!(
                send_err.to_string().contains(PLANE_HELLO_REQUIRED_ERR),
                "unexpected send_direct error: {send_err}"
            );
            let ack_err = alice
                .send_with_receive_ack_with_class(
                    bob_peer,
                    b"blocked",
                    Duration::from_secs(1),
                    UploadClass::BriefWait,
                )
                .await
                .expect("network node must be initialized")
                .expect_err("outbound acked DM must be gated while Pending");
            assert!(
                ack_err.to_string().contains(PLANE_HELLO_REQUIRED_ERR),
                "unexpected send_with_receive_ack_with_class error: {ack_err}"
            );

            // Backdate Pending past PLANE_LEGACY_GRACE (std Instant does not move
            // under paused tokio time).
            let old = Instant::now()
                .checked_sub(PLANE_LEGACY_GRACE + Duration::from_secs(1))
                .expect("Instant moves back past grace");
            {
                let mut map = alice.plane_peers.lock().unwrap();
                if let Some(PlanePeerState::Pending { since, .. }) = map.get_mut(&bob_peer) {
                    *since = old;
                } else {
                    panic!("expected bob to be Pending with plane hellos dropped");
                }
            }

            tokio::time::sleep(PLANE_HELLO_RETRY_INTERVAL + Duration::from_millis(250)).await;
            assert!(
                alice
                    .try_connection_generation(&bob_peer)
                    .unwrap()
                    .is_none(),
                "hello timeout under require_plane_hello must disconnect peer"
            );
            assert!(
                !alice.plane_peers.lock().unwrap().contains_key(&bob_peer),
                "hello timeout must remove peer from plane_peers"
            );
            assert!(
                !alice.is_reconnect_suppressed(bob_peer.0),
                "hello timeout must NOT write a permanent PolicyRejection tombstone"
            );

            // Once hellos flow again, redial clears and both direct paths succeed.
            drop_hellos.store(false, std::sync::atomic::Ordering::Relaxed);
            alice.connect_addr(addr_of(2)).await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(!alice.strict_plane_gate_blocks_direct(&bob_peer));
            alice
                .send_direct(&bob_peer, &[0x42; 32], b"allowed")
                .await
                .expect("un-acked DM must succeed after plane hello clears");
            alice
                .send_with_receive_ack_with_class(
                    bob_peer,
                    b"allowed",
                    Duration::from_secs(1),
                    UploadClass::BriefWait,
                )
                .await
                .expect("network node must be initialized")
                .expect("acked DM must succeed after plane hello clears");

            alice.try_shutdown().await.unwrap();
            bob.try_shutdown().await.unwrap();
        }

        #[tokio::test(flavor = "current_thread", start_paused = true)]
        async fn issue2528_inbound_allowlist_blocks_inbound_but_allows_outbound() {
            let plane = "issue2528-inbound-allowlist";
            sim::register(plane, &sim::SimFabric::new(252_802));

            let alice_cfg = NetworkConfig {
                bind_addr: Some(addr_of(1)),
                network_id: Some(plane.to_string()),
                inbound_allowlist: std::collections::HashSet::from([[0xFF; 32]]),
                bootstrap_nodes: Vec::new(),
                mdns_enabled: false,
                port_mapping_enabled: false,
                ..NetworkConfig::default()
            };
            let alice = NetworkNode::new(alice_cfg, None, None).await.unwrap();
            let mut alice_events = alice.subscribe();
            let bob = node_at(plane, 2, None).await;
            let bob_peer = bob.peer_id();
            let charlie = node_at(plane, 3, None).await;
            let charlie_peer = charlie.peer_id();

            // Non-allowlisted charlie dials INBOUND to alice: accept loop must
            // disconnect charlie without emitting PeerConnected.
            let _ = charlie.connect_addr(addr_of(1)).await;
            tokio::time::sleep(Duration::from_millis(150)).await;
            assert!(
                alice
                    .try_connection_generation(&charlie_peer)
                    .unwrap()
                    .is_none(),
                "inbound_allowlist must disconnect non-allowlisted inbound peer"
            );
            while let Ok(ev) = alice_events.try_recv() {
                if let NetworkEvent::PeerConnected { peer_id, .. } = ev {
                    assert_ne!(
                        peer_id, charlie_peer.0,
                        "PeerConnected must not be emitted for rejected inbound peer"
                    );
                }
            }

            // Outbound dial from alice to non-allowlisted bob must still succeed
            // and stay connected.
            let connected = alice
                .connect_addr(addr_of(2))
                .await
                .expect("outbound dial to non-allowlisted peer must succeed");
            assert_eq!(connected, bob_peer);
            tokio::time::sleep(Duration::from_millis(150)).await;
            assert!(
                alice
                    .try_connection_generation(&bob_peer)
                    .unwrap()
                    .is_some(),
                "inbound_allowlist must not disconnect outbound dial"
            );
            alice.try_shutdown().await.unwrap();
            bob.try_shutdown().await.unwrap();
            charlie.try_shutdown().await.unwrap();
        }

        #[tokio::test(flavor = "current_thread", start_paused = true)]
        async fn issue2528_connect_bootstrap_addr_enforces_pinned_peers() {
            let plane = "issue2528-bootstrap-pins";
            sim::register(plane, &sim::SimFabric::new(252_803));

            let bob = node_at(plane, 2, None).await;
            let bob_peer = bob.peer_id();

            let alice_ok_cfg = NetworkConfig {
                bind_addr: Some(addr_of(1)),
                network_id: Some(plane.to_string()),
                pinned_bootstrap_peers: std::collections::HashSet::from([bob_peer.0]),
                bootstrap_nodes: Vec::new(),
                mdns_enabled: false,
                port_mapping_enabled: false,
                ..NetworkConfig::default()
            };
            let alice_ok = NetworkNode::new(alice_ok_cfg, None, None).await.unwrap();
            let connected = alice_ok
                .connect_bootstrap_addr(addr_of(2))
                .await
                .expect("pinned bootstrap peer must be accepted");
            assert_eq!(connected, bob_peer);
            assert!(
                alice_ok
                    .try_connection_generation(&bob_peer)
                    .unwrap()
                    .is_some(),
                "accepted pinned bootstrap peer must stay connected"
            );
            alice_ok.try_shutdown().await.unwrap();

            let alice_bad_cfg = NetworkConfig {
                bind_addr: Some(addr_of(3)),
                network_id: Some(plane.to_string()),
                pinned_bootstrap_peers: std::collections::HashSet::from([[0xEE; 32]]),
                bootstrap_nodes: Vec::new(),
                mdns_enabled: false,
                port_mapping_enabled: false,
                ..NetworkConfig::default()
            };
            let alice_bad = NetworkNode::new(alice_bad_cfg, None, None).await.unwrap();
            let err = alice_bad
                .connect_bootstrap_addr(addr_of(2))
                .await
                .expect_err("unpinned bootstrap peer must be rejected");
            assert!(
                err.to_string().contains("unpinned ID"),
                "unexpected connect_bootstrap_addr error: {err}"
            );
            assert!(
                alice_bad
                    .try_connection_generation(&bob_peer)
                    .unwrap()
                    .is_none(),
                "rejected unpinned bootstrap peer must be disconnected"
            );
            assert!(
                alice_bad.is_reconnect_suppressed(bob_peer.0),
                "rejected unpinned bootstrap peer must be policy-suppressed"
            );
            alice_bad.try_shutdown().await.unwrap();

            let alice_existing_cfg = NetworkConfig {
                bind_addr: Some(addr_of(4)),
                network_id: Some(plane.to_string()),
                pinned_bootstrap_peers: std::collections::HashSet::from([[0xEE; 32]]),
                bootstrap_nodes: Vec::new(),
                mdns_enabled: false,
                port_mapping_enabled: false,
                ..NetworkConfig::default()
            };
            let alice_existing = NetworkNode::new(alice_existing_cfg, None, None)
                .await
                .unwrap();
            let preconnected = alice_existing
                .connect_addr(addr_of(2))
                .await
                .expect("non-bootstrap dial establishes pre-existing connection");
            assert_eq!(preconnected, bob_peer);
            assert!(
                alice_existing
                    .try_connection_generation(&bob_peer)
                    .unwrap()
                    .is_some(),
                "pre-existing connection must be live before bootstrap check"
            );
            let err = alice_existing
                .connect_bootstrap_addr(addr_of(2))
                .await
                .expect_err("already-connected unpinned bootstrap peer must be rejected");
            assert!(
                err.to_string().contains("unpinned ID"),
                "unexpected already-connected connect_bootstrap_addr error: {err}"
            );
            assert!(
                alice_existing
                    .try_connection_generation(&bob_peer)
                    .unwrap()
                    .is_none(),
                "rejected already-connected unpinned bootstrap peer must be disconnected"
            );
            assert!(
                alice_existing.is_reconnect_suppressed(bob_peer.0),
                "rejected already-connected unpinned bootstrap peer must be policy-suppressed"
            );
            alice_existing.try_shutdown().await.unwrap();
            bob.try_shutdown().await.unwrap();
        }

        #[tokio::test(flavor = "current_thread")]
        async fn failed_dials_are_remembered_across_a_restart() {
            let plane = "dial-guard-restart";
            sim::register(plane, &sim::SimFabric::new(259_505));
            let dir = tempfile::tempdir().unwrap();
            let carol = node_at(plane, 3, None).await;
            let alice = node_at(plane, 1, Some(dir.path())).await;
            alice.connect_addr(addr_of(3)).await.unwrap();
            let dead = ant_quic::PeerId([77; 32]);
            alice
                .connect_peer_with_addrs(dead, vec![addr_of(77)])
                .await
                .unwrap_err();
            assert_eq!(alice.dead_peer_backoff.failures(&dead.0), Some(1));
            alice.try_shutdown().await.unwrap();

            let restarted = node_at(plane, 4, Some(dir.path())).await;
            assert_eq!(restarted.dead_peer_backoff.failures(&dead.0), Some(1));
            restarted.connect_addr(addr_of(3)).await.unwrap();
            assert_eq!(
                restarted.dead_peer_backoff.failures(&dead.0),
                Some(1),
                "joining the network does not reset dead peers"
            );
            restarted.try_shutdown().await.unwrap();
            carol.try_shutdown().await.unwrap();
        }

        /// Fresh refused connections (seed-pin mismatch outbound/inbound,
        /// outbound identity mismatch, and inbound allowlist rejection) must
        /// fail closed in `spawn_session_ledger_watcher` and never clear
        /// dead-peer backoff, `while_isolated` records, or `linked_peers`.
        #[tokio::test(flavor = "current_thread", start_paused = true)]
        async fn fresh_refused_connections_do_not_end_backoff() {
            const PINS: [SeedPeerPin; 1] = [SeedPeerPin {
                addr: "198.18.0.2:5483",
                expected_peer_ids: &[&[0xAB; 32]],
            }];
            let iso = ant_quic::PeerId([0x55; 32]);
            let hold_bob_and_iso = |alice: &NetworkNode, bob_peer: &AntPeerId| {
                hold_peer(alice, bob_peer);
                let failed_at = crate::dm::now_unix_ms() - 46_000;
                alice
                    .dead_peer_backoff
                    .record_failure(iso.0, failed_at, true, 1.0);
                assert_eq!(alice.dead_peer_backoff.failures(&iso.0), Some(1));
            };

            for (seed, case) in (259_530..).zip([
                "outbound_addr_pin",
                "outbound_peer_pin",
                "inbound_pin",
                "outbound_identity_mismatch",
                "inbound_allowlist",
            ]) {
                let plane = format!("dial-guard-fresh-refused-{case}");
                sim::register(&plane, &sim::SimFabric::new(seed));
                let alice = if case == "inbound_allowlist" {
                    let config = NetworkConfig {
                        bind_addr: Some(addr_of(1)),
                        network_id: Some(plane.clone()),
                        bootstrap_nodes: Vec::new(),
                        inbound_allowlist: std::collections::HashSet::from([[0xFF; 32]]),
                        mdns_enabled: false,
                        port_mapping_enabled: false,
                        ..NetworkConfig::default()
                    };
                    NetworkNode::new(config, None, None).await.unwrap()
                } else {
                    node_at(&plane, 1, None).await
                };
                let bob = node_at(&plane, 2, None).await;
                let bob_peer = bob.peer_id();
                hold_bob_and_iso(&alice, &bob_peer);

                match case {
                    "outbound_addr_pin" => {
                        let pins = TestPinTableGuard::set(&PINS);
                        assert!(alice.connect_addr(addr_of(2)).await.is_err());
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        drop(pins);
                    }
                    "outbound_peer_pin" => {
                        let pins = TestPinTableGuard::set(&PINS);
                        assert!(alice
                            .connect_peer_with_addrs(bob_peer, vec![addr_of(2)])
                            .await
                            .is_err());
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        drop(pins);
                    }
                    "inbound_pin" => {
                        let pins = TestPinTableGuard::set(&PINS);
                        let _ = bob.connect_addr(addr_of(1)).await;
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        drop(pins);
                    }
                    "outbound_identity_mismatch" => {
                        let wrong_peer = ant_quic::PeerId([0xAA; 32]);
                        assert_ne!(wrong_peer, bob_peer);
                        assert!(alice
                            .connect_peer_with_addrs(wrong_peer, vec![addr_of(2)])
                            .await
                            .is_err());
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                    "inbound_allowlist" => {
                        bob.connect_addr(addr_of(1)).await.unwrap();
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                    _ => unreachable!(),
                }

                assert_eq!(
                    alice.dead_peer_backoff.failures(&bob_peer.0),
                    Some(1),
                    "{case}: refused connection cleared peer backoff"
                );
                assert_eq!(
                    alice.dead_peer_backoff.failures(&iso.0),
                    Some(1),
                    "{case}: refused connection cleared while_isolated backoff"
                );
                assert_eq!(
                    alice.linked_peers.len(),
                    0,
                    "{case}: refused connection entered linked_peers"
                );
                assert!(
                    alice.is_isolated(),
                    "{case}: refused connection ended isolation"
                );
                alice.try_shutdown().await.unwrap();
                bob.try_shutdown().await.unwrap();
            }
        }

        /// A caller-bounded dial to a silent peer that times out past
        /// `ABANDONED_DIAL_COUNTS_AFTER` records a failure, and once the
        /// first episode window closes the reconnect ladder holds off.
        #[tokio::test(flavor = "current_thread", start_paused = true)]
        async fn abandoned_dial_past_threshold_records_failure_and_holds_ladder() {
            let plane = "dial-guard-abandoned";
            sim::register(plane, &sim::SimFabric::new(259_540));
            let alice = Arc::new(node_at(plane, 1, None).await);
            let carol = node_at(plane, 3, None).await;
            alice.connect_addr(addr_of(3)).await.unwrap();
            let dead = ant_quic::PeerId([0x77; 32]);

            // Abandoning before ABANDONED_DIAL_COUNTS_AFTER records nothing.
            let (reached1_tx, reached1_rx) = tokio::sync::oneshot::channel();
            let (_resume1_tx, resume1_rx) = tokio::sync::oneshot::channel();
            alice.pause_next_peer_dial_for_test(dead, reached1_tx, resume1_rx);
            let a1 = Arc::clone(&alice);
            let short = tokio::spawn(async move {
                tokio::time::timeout(
                    Duration::from_secs(1),
                    a1.connect_peer_with_addrs(dead, vec![addr_of(77)]),
                )
                .await
            });
            reached1_rx.await.unwrap();
            assert!(short.await.unwrap().is_err(), "1 s timeout must elapse");
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert_eq!(alice.dead_peer_backoff.failures(&dead.0), None);

            // Abandoning past ABANDONED_DIAL_COUNTS_AFTER (10 s) records failure #1.
            let (reached2_tx, reached2_rx) = tokio::sync::oneshot::channel();
            let (_resume2_tx, resume2_rx) = tokio::sync::oneshot::channel();
            alice.pause_next_peer_dial_for_test(dead, reached2_tx, resume2_rx);
            let a2 = Arc::clone(&alice);
            let long = tokio::spawn(async move {
                tokio::time::timeout(
                    Duration::from_secs(10),
                    a2.connect_peer_with_addrs(dead, vec![addr_of(77)]),
                )
                .await
            });
            reached2_rx.await.unwrap();
            assert!(long.await.unwrap().is_err(), "10 s timeout must elapse");
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert_eq!(alice.dead_peer_backoff.failures(&dead.0), Some(1));
            assert_eq!(
                alice.one_sided_repair_backoff_remaining(dead.0),
                None,
                "still inside the 45 s first episode window"
            );

            // Once the 45 s episode window closes, the ladder holds off.
            alice
                .dead_peer_backoff
                .age_for_test(&dead.0, Duration::from_secs(46));
            assert_eq!(
                alice.one_sided_repair_backoff_remaining(dead.0),
                Some(Duration::ZERO)
            );
            assert!(alice.is_seed_link_shed(dead.0));
            assert_eq!(ladder_dials(&alice, dead, addr_of(77)).await, 0);

            alice.try_shutdown().await.unwrap();
            carol.try_shutdown().await.unwrap();
        }

        /// A live peer that needs 12 s to connect: sends that give up after
        /// 3 s, alone or overlapping on one dial, must not lengthen its
        /// backoff, or the `OnlineReconnector`'s 35 s dial never goes out.
        #[tokio::test(flavor = "current_thread", start_paused = true)]
        async fn short_send_dials_do_not_hold_back_a_slow_live_peer() {
            let plane = "dial-guard-slow-peer";
            sim::register(plane, &sim::SimFabric::new(259_541));
            let alice = node_at(plane, 1, None).await;
            let bob = node_at(plane, 2, None).await;
            let carol = node_at(plane, 3, None).await;
            alice.connect_addr(addr_of(3)).await.unwrap();
            let bob_peer = bob.peer_id();
            let send = || {
                let alice = alice.clone();
                tokio::spawn(async move {
                    alice
                        .refresh_peer_connection(&bob_peer, None, "test".to_string())
                        .await
                })
            };

            hold_peer(&alice, &bob_peer);
            for overlapping in [1, 1, 4] {
                // The previous hold has run out.
                alice
                    .dead_peer_backoff
                    .age_for_test(&bob_peer.0, Duration::from_secs(2 * 3600));
                let before = alice.peer_dial_executions_for_test();
                let (reached_tx, reached) = tokio::sync::oneshot::channel();
                let (_resume, resume_rx) = tokio::sync::oneshot::channel();
                alice.pause_next_peer_dial_for_test(bob_peer, reached_tx, resume_rx);
                let mut sends = vec![send()];
                reached.await.unwrap();
                for _ in 1..overlapping {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    sends.push(send());
                }
                for sent in sends {
                    assert!(sent.await.unwrap().is_err(), "3 s send dial must time out");
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
                assert_eq!(alice.peer_dial_executions_for_test(), before + 1);
            }

            // Past any episode window, where a new hold would apply.
            alice
                .dead_peer_backoff
                .age_for_test(&bob_peer.0, Duration::from_secs(46));
            assert_eq!(
                (
                    alice.dead_peer_backoff.failures(&bob_peer.0),
                    alice.one_sided_repair_backoff_remaining(bob_peer.0),
                ),
                (Some(1), None),
                "the reconnector must be free to dial"
            );

            let (reached_tx, reached) = tokio::sync::oneshot::channel();
            let (resume, resume_rx) = tokio::sync::oneshot::channel();
            alice.pause_next_peer_dial_for_test(bob_peer, reached_tx, resume_rx);
            let dialer = alice.clone();
            let coordinated = tokio::spawn(async move {
                tokio::time::timeout(
                    Duration::from_secs(35),
                    dialer.connect_peer_with_addrs_with_method(bob_peer, vec![addr_of(2)], false),
                )
                .await
            });
            reached.await.unwrap();
            tokio::time::sleep(Duration::from_secs(12)).await;
            resume.send(()).unwrap();
            assert_eq!(coordinated.await.unwrap().unwrap().unwrap().1, bob_peer);
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(alice.dead_peer_backoff.failures(&bob_peer.0), None);

            for node in [alice, bob, carol] {
                node.try_shutdown().await.unwrap();
            }
        }
    }

    mod peer_dial_coalescing_tests {
        use super::*;
        use saorsa_gossip_transport::GossipTransport;

        async fn sim_node(plane: &str, host: u8) -> (NetworkNode, SocketAddr) {
            let addr = SocketAddr::from(([198, 18, 0, host], 5483));
            let config = NetworkConfig {
                bind_addr: Some(addr),
                network_id: Some(plane.to_string()),
                bootstrap_nodes: Vec::new(),
                mdns_enabled: false,
                port_mapping_enabled: false,
                ..NetworkConfig::default()
            };
            let node = NetworkNode::new(config, None, None).await.unwrap();
            (node, addr)
        }

        async fn wait_for_waiters(node: &NetworkNode, peer_id: &AntPeerId, expected: usize) {
            for _ in 0..1024 {
                if node.in_flight_peer_dial_waiters_for_test(peer_id) == expected {
                    return;
                }
                tokio::task::yield_now().await;
            }
            panic!(
                "expected {} waiters for {:?}, observed {}",
                expected,
                peer_id,
                node.in_flight_peer_dial_waiters_for_test(peer_id)
            );
        }

        #[tokio::test(flavor = "current_thread")]
        async fn concurrent_dials_same_peer_coalesce_into_single_flight() {
            let plane = "coalesce-same-peer";
            let fabric = sim::SimFabric::new(233501);
            sim::register(plane, &fabric);
            let (alice, _) = sim_node(plane, 1).await;
            let (bob, bob_addr) = sim_node(plane, 2).await;
            let bob_peer = bob.peer_id();
            let bob_gossip = ant_to_gossip_peer_id(&bob_peer);

            let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
            let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
            alice.pause_next_peer_dial_for_test(bob_peer, reached_tx, resume_rx);

            let a1 = alice.clone();
            let leader =
                tokio::spawn(
                    async move { a1.connect_peer_with_addrs(bob_peer, vec![bob_addr]).await },
                );
            reached_rx.await.unwrap();

            let a2 = alice.clone();
            let follower_addrs =
                tokio::spawn(
                    async move { a2.connect_peer_with_addrs(bob_peer, vec![bob_addr]).await },
                );
            let a3 = alice.clone();
            let follower_gossip =
                tokio::spawn(async move { GossipTransport::dial(&a3, bob_gossip, bob_addr).await });
            let a4 = alice.clone();
            let follower_peer = tokio::spawn(async move { a4.connect_peer(bob_peer).await });

            wait_for_waiters(&alice, &bob_peer, 4).await;
            assert_eq!(alice.peer_dial_executions_for_test(), 1);
            assert_eq!(alice.in_flight_peer_dial_count_for_test(), 1);

            let _ = resume_tx.send(());

            let (r1, r2, r3, r4) =
                tokio::join!(leader, follower_addrs, follower_gossip, follower_peer);
            assert_eq!(r1.unwrap().unwrap(), (bob_addr, bob_peer));
            assert_eq!(r2.unwrap().unwrap(), (bob_addr, bob_peer));
            r3.unwrap().unwrap();
            assert_eq!(r4.unwrap().unwrap(), (bob_addr, bob_peer));
            assert_eq!(alice.peer_dial_executions_for_test(), 1);
            assert_eq!(alice.in_flight_peer_dial_count_for_test(), 0);

            alice.try_shutdown().await.unwrap();
            bob.try_shutdown().await.unwrap();
        }

        #[tokio::test(flavor = "current_thread")]
        async fn concurrent_dials_different_peers_run_independently() {
            let plane = "coalesce-diff-peers";
            let fabric = sim::SimFabric::new(233502);
            sim::register(plane, &fabric);
            let (alice, _) = sim_node(plane, 1).await;
            let (bob, bob_addr) = sim_node(plane, 2).await;
            let (carol, carol_addr) = sim_node(plane, 3).await;
            let bob_peer = bob.peer_id();
            let carol_peer = carol.peer_id();

            let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
            let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
            alice.pause_next_peer_dial_for_test(bob_peer, reached_tx, resume_rx);

            let a1 = alice.clone();
            let bob_dial =
                tokio::spawn(
                    async move { a1.connect_peer_with_addrs(bob_peer, vec![bob_addr]).await },
                );
            reached_rx.await.unwrap();

            let carol_res = alice
                .connect_peer_with_addrs(carol_peer, vec![carol_addr])
                .await
                .unwrap();
            assert_eq!(carol_res, (carol_addr, carol_peer));
            assert_eq!(alice.in_flight_peer_dial_count_for_test(), 1);

            let _ = resume_tx.send(());
            assert_eq!(bob_dial.await.unwrap().unwrap(), (bob_addr, bob_peer));
            assert_eq!(alice.peer_dial_executions_for_test(), 2);
            assert_eq!(alice.in_flight_peer_dial_count_for_test(), 0);

            alice.try_shutdown().await.unwrap();
            bob.try_shutdown().await.unwrap();
            carol.try_shutdown().await.unwrap();
        }

        #[tokio::test(flavor = "current_thread")]
        async fn leader_cancellation_keeps_flight_alive_for_follower() {
            let plane = "coalesce-leader-cancel";
            let fabric = sim::SimFabric::new(233503);
            sim::register(plane, &fabric);
            let (alice, _) = sim_node(plane, 1).await;
            let (bob, bob_addr) = sim_node(plane, 2).await;
            let bob_peer = bob.peer_id();

            let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
            let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
            alice.pause_next_peer_dial_for_test(bob_peer, reached_tx, resume_rx);

            let a1 = alice.clone();
            let leader =
                tokio::spawn(
                    async move { a1.connect_peer_with_addrs(bob_peer, vec![bob_addr]).await },
                );
            reached_rx.await.unwrap();

            let a2 = alice.clone();
            let follower =
                tokio::spawn(
                    async move { a2.connect_peer_with_addrs(bob_peer, vec![bob_addr]).await },
                );
            wait_for_waiters(&alice, &bob_peer, 2).await;

            leader.abort();
            assert!(leader.await.unwrap_err().is_cancelled());
            wait_for_waiters(&alice, &bob_peer, 1).await;
            assert_eq!(alice.in_flight_peer_dial_count_for_test(), 1);

            let _ = resume_tx.send(());
            assert_eq!(follower.await.unwrap().unwrap(), (bob_addr, bob_peer));
            assert_eq!(alice.peer_dial_executions_for_test(), 1);
            assert_eq!(alice.in_flight_peer_dial_count_for_test(), 0);

            alice.try_shutdown().await.unwrap();
            bob.try_shutdown().await.unwrap();
        }

        #[tokio::test(flavor = "current_thread")]
        async fn last_waiter_cancellation_aborts_flight_and_clears_slot() {
            let plane = "coalesce-last-waiter-cancel";
            let fabric = sim::SimFabric::new(233504);
            sim::register(plane, &fabric);
            let (alice, _) = sim_node(plane, 1).await;
            let (bob, bob_addr) = sim_node(plane, 2).await;
            let bob_peer = bob.peer_id();

            let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
            let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
            alice.pause_next_peer_dial_for_test(bob_peer, reached_tx, resume_rx);

            let a1 = alice.clone();
            let only_caller =
                tokio::spawn(
                    async move { a1.connect_peer_with_addrs(bob_peer, vec![bob_addr]).await },
                );
            reached_rx.await.unwrap();

            only_caller.abort();
            assert!(only_caller.await.unwrap_err().is_cancelled());
            assert_eq!(alice.in_flight_peer_dial_count_for_test(), 0);
            for _ in 0..64 {
                if resume_tx.is_closed() {
                    break;
                }
                tokio::task::yield_now().await;
            }
            assert!(resume_tx.is_closed());

            let next = alice
                .connect_peer_with_addrs(bob_peer, vec![bob_addr])
                .await
                .unwrap();
            assert_eq!(next, (bob_addr, bob_peer));
            assert_eq!(alice.peer_dial_executions_for_test(), 2);
            assert_eq!(alice.in_flight_peer_dial_count_for_test(), 0);

            alice.try_shutdown().await.unwrap();
            bob.try_shutdown().await.unwrap();
        }

        #[tokio::test(flavor = "current_thread")]
        async fn identical_failed_dials_coalesce_without_retry() {
            let plane = "coalesce-failed-same";
            let fabric = sim::SimFabric::new(233505);
            sim::register(plane, &fabric);
            let (alice, _) = sim_node(plane, 1).await;
            let missing_peer = ant_quic::PeerId([0x77u8; 32]);
            let dead_addr = SocketAddr::from(([198, 18, 0, 99], 5483));

            let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
            let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
            alice.pause_next_peer_dial_for_test(missing_peer, reached_tx, resume_rx);

            let a1 = alice.clone();
            let leader = tokio::spawn(async move {
                a1.connect_peer_with_addrs(missing_peer, vec![dead_addr])
                    .await
            });
            reached_rx.await.unwrap();

            let a2 = alice.clone();
            let follower = tokio::spawn(async move {
                a2.connect_peer_with_addrs(missing_peer, vec![dead_addr])
                    .await
            });
            wait_for_waiters(&alice, &missing_peer, 2).await;

            let _ = resume_tx.send(());
            let (r1, r2) = tokio::join!(leader, follower);
            assert!(r1.unwrap().is_err());
            assert!(r2.unwrap().is_err());
            assert_eq!(alice.peer_dial_executions_for_test(), 1);
            assert_eq!(alice.in_flight_peer_dial_count_for_test(), 0);

            alice.try_shutdown().await.unwrap();
        }

        #[tokio::test(flavor = "current_thread")]
        async fn follower_with_additional_addrs_retries_after_narrower_flight_fails() {
            let plane = "coalesce-broader-addrs";
            let fabric = sim::SimFabric::new(233506);
            sim::register(plane, &fabric);
            let (alice, _) = sim_node(plane, 1).await;
            let (bob, bob_addr) = sim_node(plane, 2).await;
            let bob_peer = bob.peer_id();
            let dead_addr = SocketAddr::from(([198, 18, 0, 99], 5483));

            let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
            let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
            alice.pause_next_peer_dial_for_test(bob_peer, reached_tx, resume_rx);

            let a1 = alice.clone();
            let leader =
                tokio::spawn(
                    async move { a1.connect_peer_with_addrs(bob_peer, vec![dead_addr]).await },
                );
            reached_rx.await.unwrap();

            let a2 = alice.clone();
            let follower = tokio::spawn(async move {
                a2.connect_peer_with_addrs(bob_peer, vec![dead_addr, bob_addr])
                    .await
            });
            wait_for_waiters(&alice, &bob_peer, 2).await;

            let _ = resume_tx.send(());
            let (r1, r2) = tokio::join!(leader, follower);
            assert!(r1.unwrap().is_err());
            assert_eq!(r2.unwrap().unwrap(), (bob_addr, bob_peer));
            assert_eq!(alice.peer_dial_executions_for_test(), 2);
            assert_eq!(alice.in_flight_peer_dial_count_for_test(), 0);

            alice.try_shutdown().await.unwrap();
            bob.try_shutdown().await.unwrap();
        }

        #[tokio::test(flavor = "current_thread")]
        async fn full_dial_follower_retries_after_direct_only_flight_fails() {
            let plane = "coalesce-direct-only-retry";
            let fabric = sim::SimFabric::new(233507);
            sim::register(plane, &fabric);
            let (alice, _) = sim_node(plane, 1).await;
            let (bob, bob_addr) = sim_node(plane, 2).await;
            let bob_peer = bob.peer_id();
            let dead_addr = SocketAddr::from(([198, 18, 0, 99], 5483));

            let (reached1_tx, reached1_rx) = tokio::sync::oneshot::channel();
            let (resume1_tx, resume1_rx) = tokio::sync::oneshot::channel();
            alice.pause_next_peer_dial_for_test(bob_peer, reached1_tx, resume1_rx);

            let a1 = alice.clone();
            let leader = tokio::spawn(async move {
                a1.connect_peer_with_addrs_with_method(bob_peer, vec![dead_addr], true)
                    .await
            });
            reached1_rx.await.unwrap();

            let a2 = alice.clone();
            let follower = tokio::spawn(async move {
                a2.connect_peer_with_addrs_with_method(bob_peer, vec![dead_addr], false)
                    .await
            });
            wait_for_waiters(&alice, &bob_peer, 2).await;

            let (reached2_tx, reached2_rx) = tokio::sync::oneshot::channel();
            let (resume2_tx, resume2_rx) = tokio::sync::oneshot::channel();
            alice.pause_next_peer_dial_for_test(bob_peer, reached2_tx, resume2_rx);

            let _ = resume1_tx.send(());
            assert!(leader.await.unwrap().is_err());

            reached2_rx.await.unwrap();
            alice
                .upsert_peer_hints(bob_peer, vec![bob_addr], None)
                .await
                .unwrap();
            let _ = resume2_tx.send(());

            let (addr, peer, _) = follower.await.unwrap().unwrap();
            assert_eq!((addr, peer), (bob_addr, bob_peer));
            assert_eq!(alice.peer_dial_executions_for_test(), 2);
            assert_eq!(alice.in_flight_peer_dial_count_for_test(), 0);

            alice.try_shutdown().await.unwrap();
            bob.try_shutdown().await.unwrap();
        }

        #[tokio::test(flavor = "current_thread")]
        async fn shutdown_aborts_in_flight_coalesced_dial_cleanly() {
            let plane = "coalesce-shutdown";
            let fabric = sim::SimFabric::new(233508);
            sim::register(plane, &fabric);
            let (alice, _) = sim_node(plane, 1).await;
            let (bob, bob_addr) = sim_node(plane, 2).await;
            let bob_peer = bob.peer_id();

            let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
            let (_resume_tx, resume_rx) = tokio::sync::oneshot::channel();
            alice.pause_next_peer_dial_for_test(bob_peer, reached_tx, resume_rx);

            let a1 = alice.clone();
            let leader =
                tokio::spawn(
                    async move { a1.connect_peer_with_addrs(bob_peer, vec![bob_addr]).await },
                );
            reached_rx.await.unwrap();

            let a2 = alice.clone();
            let follower =
                tokio::spawn(
                    async move { a2.connect_peer_with_addrs(bob_peer, vec![bob_addr]).await },
                );
            wait_for_waiters(&alice, &bob_peer, 2).await;

            alice.try_shutdown().await.unwrap();

            let (r1, r2) = tokio::join!(leader, follower);
            let e1 = r1.unwrap().unwrap_err().to_string();
            let e2 = r2.unwrap().unwrap_err().to_string();
            assert!(
                e1.contains("dial abandoned"),
                "unexpected leader error: {e1}"
            );
            assert!(
                e2.contains("dial abandoned"),
                "unexpected follower error: {e2}"
            );
            assert_eq!(alice.in_flight_peer_dial_count_for_test(), 0);

            bob.try_shutdown().await.unwrap();
        }

        #[tokio::test(flavor = "current_thread")]
        async fn suppressed_peer_refused_before_and_mid_flight() {
            let plane = "coalesce-suppression";
            let fabric = sim::SimFabric::new(233509);
            sim::register(plane, &fabric);
            let (alice, _) = sim_node(plane, 1).await;
            let (bob, bob_addr) = sim_node(plane, 2).await;
            let bob_peer = bob.peer_id();

            let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
            let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
            alice.pause_next_peer_dial_for_test(bob_peer, reached_tx, resume_rx);

            let a1 = alice.clone();
            let leader =
                tokio::spawn(
                    async move { a1.connect_peer_with_addrs(bob_peer, vec![bob_addr]).await },
                );
            reached_rx.await.unwrap();

            let a2 = alice.clone();
            let follower =
                tokio::spawn(
                    async move { a2.connect_peer_with_addrs(bob_peer, vec![bob_addr]).await },
                );
            wait_for_waiters(&alice, &bob_peer, 2).await;

            alice
                .disconnect_with_reason(&bob_peer, DisconnectReason::PolicyRejection)
                .await
                .unwrap();

            let refused_new = alice
                .connect_peer_with_addrs(bob_peer, vec![bob_addr])
                .await;
            assert!(refused_new.is_err());

            let _ = resume_tx.send(());
            let (r1, r2) = tokio::join!(leader, follower);
            assert!(r1.unwrap().is_err());
            assert!(r2.unwrap().is_err());
            assert_eq!(alice.peer_dial_executions_for_test(), 1);
            assert!(!alice.is_connected(&bob_peer).await);

            alice.try_shutdown().await.unwrap();
            bob.try_shutdown().await.unwrap();
        }
    }
}

#[cfg(test)]
mod peer_rtt_tests {
    use super::*;
    use saorsa_gossip_transport::GossipTransport;

    async fn loopback_node() -> NetworkNode {
        NetworkNode::new(
            NetworkConfig {
                bind_addr: Some("127.0.0.1:0".parse().expect("loopback")),
                bootstrap_nodes: Vec::new(),
                mdns_enabled: false,
                port_mapping_enabled: false,
                ..NetworkConfig::default()
            },
            None,
            None,
        )
        .await
        .expect("loopback node")
    }

    async fn sim_node(plane: &str, host: u8) -> (NetworkNode, SocketAddr) {
        let addr = SocketAddr::from(([198, 18, 0, host], 5483));
        let config = NetworkConfig {
            bind_addr: Some(addr),
            network_id: Some(plane.to_string()),
            bootstrap_nodes: Vec::new(),
            mdns_enabled: false,
            port_mapping_enabled: false,
            ..NetworkConfig::default()
        };
        let node = NetworkNode::new(config, None, None).await.unwrap();
        (node, addr)
    }

    #[tokio::test]
    async fn peer_rtt_reports_live_quic_srtt_and_clears_on_disconnect_and_lock_contention() {
        let alice = loopback_node().await;
        let bob = loopback_node().await;
        let bob_peer = bob.peer_id();
        let bob_gossip = ant_to_gossip_peer_id(&bob_peer);
        let unknown_gossip = GossipPeerId::new([0xEE; 32]);

        assert_eq!(GossipTransport::peer_rtt(&alice, unknown_gossip), None);
        assert_eq!(GossipTransport::peer_rtt(&alice, bob_gossip), None);

        let mut bob_addr = bob.bound_addr().await.expect("bob bound addr");
        if bob_addr.ip().is_unspecified() {
            bob_addr.set_ip(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
        }
        alice.connect_addr(bob_addr).await.expect("connect bob");

        let rtt = GossipTransport::peer_rtt(&alice, bob_gossip)
            .expect("connected loopback QUIC peer must report RTT");
        assert!(
            rtt > Duration::ZERO && rtt < Duration::from_secs(5),
            "expected finite positive loopback QUIC SRTT, got {rtt:?}"
        );

        // Synchronous try_read must return None rather than block when the node slot is locked.
        {
            let _write_guard = alice.node.write().await;
            assert_eq!(GossipTransport::peer_rtt(&alice, bob_gossip), None);
        }
        assert!(GossipTransport::peer_rtt(&alice, bob_gossip).is_some());

        alice.disconnect(&bob_peer).await.expect("disconnect bob");
        assert_eq!(GossipTransport::peer_rtt(&alice, bob_gossip), None);

        alice.try_shutdown().await.unwrap();
        assert_eq!(GossipTransport::peer_rtt(&alice, bob_gossip), None);
        bob.try_shutdown().await.unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn peer_rtt_returns_none_for_sim_backend() {
        let plane = "peer-rtt-sim-none";
        let fabric = sim::SimFabric::new(316001);
        sim::register(plane, &fabric);
        let (alice, _) = sim_node(plane, 1).await;
        let (bob, bob_addr) = sim_node(plane, 2).await;
        let bob_peer = bob.peer_id();
        let bob_gossip = ant_to_gossip_peer_id(&bob_peer);

        alice
            .connect_peer_with_addrs(bob_peer, vec![bob_addr])
            .await
            .expect("sim connect");
        assert!(alice.is_connected(&bob_peer).await);
        assert_eq!(GossipTransport::peer_rtt(&alice, bob_gossip), None);

        alice.try_shutdown().await.unwrap();
        bob.try_shutdown().await.unwrap();
    }
}
