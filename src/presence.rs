//! Presence system integration for x0x.
//!
//! Wraps [`saorsa_gossip_presence::PresenceManager`] to provide presence
//! beacons, FOAF discovery, and online/offline events for the agent network.
//!
//! This module provides:
//! - [`PresenceConfig`](crate::presence::PresenceConfig) — tunable parameters for beacon interval, FOAF TTL, etc.
//! - [`PresenceEvent`](crate::presence::PresenceEvent) — online/offline notifications for discovered agents.
//! - [`PresenceWrapper`](crate::presence::PresenceWrapper) — lifecycle wrapper around the underlying `PresenceManager`.
//! - `PeerBeaconStats` — per-peer inter-arrival tracking for adaptive failure detection.
//! - `global_presence_topic` — the canonical presence topic for FOAF queries.
//! - `peer_to_agent_id` — resolve a gossip `PeerId` to an `AgentId` via the discovery cache.
//! - `presence_record_to_discovered_agent` — convert a `PresenceRecord` into a `DiscoveredAgent`.
//! - `foaf_peer_score` — quality score for FOAF routing (lower jitter = higher score).

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;

use saorsa_gossip_groups::GroupContext;
use saorsa_gossip_presence::PresenceManager;
use saorsa_gossip_types::{PeerId, PresenceRecord, TopicId};
use tokio::sync::{broadcast, RwLock};
use tokio::task::JoinHandle;

use crate::contacts::ContactStore;
use crate::error::NetworkError;
use crate::identity::{AgentId, MachineId};
use crate::network::NetworkNode;
use crate::trust::{TrustContext, TrustDecision, TrustEvaluator};
use crate::DiscoveredAgent;

/// Maximum number of beacon inter-arrival intervals tracked per peer.
///
/// A window of 10 gives a 95 % confidence interval on the mean that is
/// tight enough for practical failure detection without excessive memory.
const INTER_ARRIVAL_WINDOW: usize = 10;

/// Lower bound on the adaptive offline timeout (seconds).
///
/// Even for peers with very stable, frequent beacons we never declare them
/// offline in fewer than 3 minutes — protects against brief connectivity blips.
const ADAPTIVE_TIMEOUT_FLOOR_SECS: f64 = 180.0;

/// Upper bound on the adaptive offline timeout (seconds).
///
/// We never wait more than 10 minutes before declaring a peer offline,
/// regardless of how infrequent or jittery its beacons are.
const ADAPTIVE_TIMEOUT_CEILING_SECS: f64 = 600.0;

/// Maximum number of peers retained in `PresenceWrapper::peer_stats`.
///
/// Bounds memory under peer churn or beacon bursts. When the cap is exceeded,
/// absent grace-window peers are evicted first (emitting `AgentOffline`
/// immediately) before online peers; evicted peers lose adaptive grace-window
/// tracking and FOAF candidate entries until they next reconnect.
const MAX_PEER_STATS_ENTRIES: usize = 4096;

/// Minimum backing capacity retained before shrinking internal presence maps/sets.
const SHRINK_CAPACITY_FLOOR: usize = 64;

/// Number of presence events emitted before yielding to the Tokio scheduler.
///
/// Kept well below the 256-slot broadcast channel capacity so active subscribers
/// can drain events during mass timeouts or cap evictions without lagging.
const EVENT_BURST_YIELD_INTERVAL: usize = 64;

/// The global presence topic used for FOAF queries.
///
/// All x0x agents publish beacons to this topic so that FOAF random-walk
/// queries can discover them without knowing their shard upfront.
pub const GLOBAL_PRESENCE_TOPIC_NAME: &str = "x0x.presence.global";

/// Returns the canonical [`TopicId`] for the global presence topic.
///
/// This is deterministic: the same string always hashes to the same `TopicId`.
#[must_use]
pub fn global_presence_topic() -> TopicId {
    TopicId::from_entity(GLOBAL_PRESENCE_TOPIC_NAME)
}

/// Resolve a gossip [`PeerId`] to an [`AgentId`] using the identity discovery cache.
///
/// Because `MachineId(peer.0)` is the conversion between gossip `PeerId` and the
/// x0x `MachineId`, we scan the cache for an entry whose `machine_id` matches.
///
/// Returns `None` if the peer is not yet in the cache.
///
/// # Complexity
///
/// O(n) where n is the number of known agents. This is acceptable for networks
/// up to ~10 000 agents. A full reverse index (`MachineId → AgentId`) is
/// planned for a future phase when scale demands it.
#[must_use]
pub fn peer_to_agent_id(
    peer_id: PeerId,
    cache: &HashMap<AgentId, DiscoveredAgent>,
) -> Option<AgentId> {
    let machine = MachineId(*peer_id.as_bytes());
    cache
        .values()
        .find(|entry| entry.machine_id == machine)
        .map(|entry| entry.agent_id)
}

/// Parse a slice of address-hint strings into [`std::net::SocketAddr`]s.
///
/// Invalid or unparseable strings are silently skipped, and any address that
/// is not globally advertisable is dropped. This is the inbound defence for
/// presence beacons — older peers that still advertise RFC1918/ULA/loopback
/// entries must not force us to dial their unreachable LAN addresses.
#[must_use]
pub fn parse_addr_hints(hints: &[String]) -> Vec<std::net::SocketAddr> {
    hints
        .iter()
        .filter_map(|h| h.parse::<std::net::SocketAddr>().ok())
        .map(crate::network::normalize_v4_mapped_addr)
        .filter(|a| crate::is_publicly_advertisable(*a))
        .collect()
}

/// Convert a `(PeerId, PresenceRecord)` pair into a [`DiscoveredAgent`].
///
/// Uses the identity discovery cache to resolve the `PeerId` to a full `AgentId`.
/// If the peer is not yet in the cache we fall back to treating the peer's bytes as
/// the `AgentId` (i.e. `AgentId(peer.0)`), which gives a resolvable but potentially
/// incomplete entry that will be enriched once the normal identity heartbeat arrives.
///
/// Returns `None` only if the record has expired (i.e. `expires < unix_now`).
#[must_use]
pub fn presence_record_to_discovered_agent(
    peer_id: PeerId,
    record: &PresenceRecord,
    cache: &HashMap<AgentId, DiscoveredAgent>,
) -> Option<DiscoveredAgent> {
    // Skip records that have already expired.
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if record.expires < now_secs {
        return None;
    }

    let addresses = parse_addr_hints(&record.addr_hints);

    // If the peer is in the discovery cache, clone the cached entry and patch
    // in the fresher address list from the presence record.
    if let Some(agent_id) = peer_to_agent_id(peer_id, cache) {
        if let Some(cached) = cache.get(&agent_id) {
            let mut updated = cached.clone();
            if !addresses.is_empty() {
                updated.addresses = addresses;
            }
            updated.last_seen = updated.last_seen.max(record.since);
            return Some(updated);
        }
    }

    // Fallback: create a minimal entry using AgentId(peer.0).
    // This will be replaced by a full entry once the identity heartbeat arrives.
    //
    // IMPORTANT: `machine_public_key` is intentionally empty here because we do
    // not yet have the ML-DSA-65 public key bytes for this peer — they are only
    // available after the normal identity announcement is received.  Callers that
    // need to verify rendezvous `ProviderSummary` signatures MUST check that
    // `machine_public_key` is non-empty before attempting verification.
    let agent_id = AgentId(*peer_id.as_bytes());
    let machine_id = MachineId(*peer_id.as_bytes());
    Some(DiscoveredAgent {
        self_name: None,
        agent_id,
        machine_id,
        user_id: None,
        addresses,
        announced_at: record.since,
        last_seen: record.since,
        machine_public_key: Vec::new(), // populated when identity heartbeat arrives
        nat_type: None,
        can_receive_direct: None,
        is_relay: None,
        is_coordinator: None,
        reachable_via: Vec::new(),
        relay_candidates: Vec::new(),
        cert_not_after: None,
        agent_certificate: None,
        cert_digest: None,
        agent_public_key: Vec::new(), // populated when identity heartbeat arrives
    })
}

/// Controls which agents are included in a presence response.
///
/// - [`Network`](PresenceVisibility::Network) returns all reachable agents that are
///   not actively blocked — useful for raw connectivity information.
/// - [`Social`](PresenceVisibility::Social) returns only agents the local user has
///   designated as Trusted or Known — the "friends" view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PresenceVisibility {
    /// Return all reachable agents regardless of trust, except blocked ones.
    Network,
    /// Return only agents whose trust level is Trusted or Known.
    Social,
}

/// Filter a list of discovered agents according to the given trust scope.
///
/// Reads the [`ContactStore`] to evaluate each agent via [`TrustEvaluator`].
///
/// - [`PresenceVisibility::Network`]: excludes [`TrustDecision::RejectBlocked`] agents.
/// - [`PresenceVisibility::Social`]: keeps only [`TrustDecision::Accept`] and
///   [`TrustDecision::AcceptWithFlag`] agents (Trusted + Known).
///
/// Agents not in the contact store (`TrustDecision::Unknown`) are:
/// - included by `Network`
/// - excluded by `Social`
#[must_use]
pub fn filter_by_trust(
    agents: Vec<DiscoveredAgent>,
    store: &ContactStore,
    visibility: PresenceVisibility,
) -> Vec<DiscoveredAgent> {
    let evaluator = TrustEvaluator::new(store);
    agents
        .into_iter()
        .filter(|agent| {
            let ctx = TrustContext {
                agent_id: &agent.agent_id,
                machine_id: &agent.machine_id,
            };
            let decision = evaluator.evaluate(&ctx);
            match visibility {
                PresenceVisibility::Network => !matches!(decision, TrustDecision::RejectBlocked),
                PresenceVisibility::Social => matches!(
                    decision,
                    TrustDecision::Accept | TrustDecision::AcceptWithFlag
                ),
            }
        })
        .collect()
}

/// Compute the FOAF routing quality score for a peer.
///
/// Peers with stable, low-jitter beacon intervals score close to 1.0 and are
/// preferred as FOAF random-walk forwarding targets. Peers with no observation
/// history score 0.5 (neutral). Peers with high jitter score close to 0.0.
///
/// Score formula: `1.0 / (1.0 + stddev)` where `stddev` is in seconds.
///
/// # Range
///
/// Always returns a value in `[0.0, 1.0]`.
#[must_use]
pub fn foaf_peer_score(stats: &PeerBeaconStats) -> f64 {
    match stats.inter_arrival_stats() {
        Some((_, stddev)) => 1.0 / (1.0 + stddev),
        None => 0.5, // Unknown stability: neutral score.
    }
}

/// Sliding-window inter-arrival statistics for a single peer's beacons.
///
/// Tracks the arrival timestamps of the last 10 beacons and exposes mean and
/// standard deviation of the inter-arrival intervals. Used by the
/// Phi-Accrual-lite adaptive timeout and by FOAF peer scoring.
#[derive(Debug, Clone)]
pub struct PeerBeaconStats {
    /// Wall-clock timestamps (unix seconds) of the last N beacon arrivals.
    /// The VecDeque is capped at `INTER_ARRIVAL_WINDOW` entries.
    last_seen: VecDeque<u64>,
    /// Wall-clock timestamp (unix seconds) when the peer was last observed
    /// present in a poll, refreshed while online without adding beacon samples.
    last_present: Option<u64>,
}

impl PeerBeaconStats {
    /// Create a new, empty stats object for a peer.
    #[must_use]
    pub fn new() -> Self {
        Self {
            last_seen: VecDeque::with_capacity(INTER_ARRIVAL_WINDOW + 1),
            last_present: None,
        }
    }

    /// Return the unix timestamp (seconds) of the most recent beacon arrival,
    /// or `None` if no beacons have been recorded yet.
    #[must_use]
    pub fn last_seen(&self) -> Option<u64> {
        self.last_seen.back().copied()
    }

    /// Record a beacon arrival at the given unix timestamp (seconds).
    ///
    /// Older entries beyond the window size (10) are evicted.
    pub fn record(&mut self, now_secs: u64) {
        self.last_seen.push_back(now_secs);
        while self.last_seen.len() > INTER_ARRIVAL_WINDOW {
            self.last_seen.pop_front();
        }
        self.last_present = Some(now_secs);
    }

    fn mark_present(&mut self, now_secs: u64) {
        self.last_present = Some(now_secs);
    }

    fn last_observed(&self) -> Option<u64> {
        self.last_present
    }

    fn sample_count(&self) -> usize {
        self.last_seen.len()
    }

    /// Return `(mean, stddev)` of beacon inter-arrival intervals in seconds.
    ///
    /// Returns `None` if fewer than 2 beacon arrivals have been recorded (not
    /// enough data to compute an interval).
    ///
    /// The standard deviation is the *population* stddev of the inter-arrival
    /// intervals, computed from the sliding window. It is intentionally not
    /// Bessel-corrected to keep the formula simple and deterministic.
    #[must_use]
    pub fn inter_arrival_stats(&self) -> Option<(f64, f64)> {
        if self.last_seen.len() < 2 {
            return None;
        }

        // Compute inter-arrival intervals.
        let intervals: Vec<f64> = self
            .last_seen
            .iter()
            .zip(self.last_seen.iter().skip(1))
            .map(|(&a, &b)| b.saturating_sub(a) as f64)
            .collect();

        let n = intervals.len() as f64;
        let mean = intervals.iter().sum::<f64>() / n;
        let variance = intervals.iter().map(|&x| (x - mean).powi(2)).sum::<f64>() / n;
        let stddev = variance.sqrt();

        Some((mean, stddev))
    }

    /// Compute the adaptive offline timeout for this peer in seconds.
    ///
    /// Uses the Phi-Accrual-lite formula:
    /// ```text
    /// timeout = clamp(mean + 3 × stddev, 180, 600)
    /// ```
    ///
    /// When fewer than 2 observations are available the `fallback_secs` value
    /// is returned unchanged.
    #[must_use]
    pub fn adaptive_timeout_secs(&self, fallback_secs: u64) -> u64 {
        match self.inter_arrival_stats() {
            Some((mean, stddev)) => {
                let raw = mean + 3.0 * stddev;
                raw.clamp(ADAPTIVE_TIMEOUT_FLOOR_SECS, ADAPTIVE_TIMEOUT_CEILING_SECS) as u64
            }
            None => fallback_secs,
        }
    }
}

impl Default for PeerBeaconStats {
    fn default() -> Self {
        Self::new()
    }
}

/// Configuration for the presence system.
#[derive(Debug, Clone)]
pub struct PresenceConfig {
    /// Interval in seconds between beacon broadcasts.
    pub beacon_interval_secs: u64,
    /// Default TTL for FOAF discovery queries.
    pub foaf_default_ttl: u8,
    /// Timeout in milliseconds for FOAF queries.
    pub foaf_timeout_ms: u64,
    /// Whether to enable periodic beacon broadcasting.
    pub enable_beacons: bool,
    /// Interval in seconds between event-loop polls (online/offline diffs).
    pub event_poll_interval_secs: u64,
    /// Fallback offline timeout (seconds) used before enough inter-arrival
    /// samples are available for the adaptive detector.
    ///
    /// Defaults to 300 s (5 minutes). Must be within
    /// `[ADAPTIVE_TIMEOUT_FLOOR_SECS, ADAPTIVE_TIMEOUT_CEILING_SECS]` for
    /// consistent behaviour, though no clamp is enforced here.
    pub adaptive_timeout_fallback_secs: u64,
    /// When `true` (the default), the legacy identity-announcement heartbeat
    /// continues to run alongside the presence beacon system.
    ///
    /// Set to `false` to run presence-only discovery (future deprecation path).
    pub legacy_coexistence_mode: bool,
}

impl Default for PresenceConfig {
    fn default() -> Self {
        Self {
            beacon_interval_secs: 60,
            foaf_default_ttl: 2,
            foaf_timeout_ms: 5000,
            enable_beacons: true,
            event_poll_interval_secs: 10,
            adaptive_timeout_fallback_secs: 300,
            legacy_coexistence_mode: true,
        }
    }
}

/// Events emitted by the presence system.
#[derive(Debug, Clone)]
pub enum PresenceEvent {
    /// An agent has come online or refreshed its beacon.
    AgentOnline {
        /// The agent that came online.
        agent_id: AgentId,
        /// Network addresses advertised by the agent.
        addresses: Vec<String>,
        /// Whether we have an active QUIC connection to this agent's machine.
        ///
        /// - `Some(true)` — we have a live connection (strongly reachable).
        /// - `Some(false)` — no active connection (beacon observed via gossip
        ///   but agent may be unreachable from us).
        /// - `None` — network layer unavailable, connectivity unknown.
        reachable: Option<bool>,
    },
    /// An agent has gone offline (beacon expired).
    AgentOffline {
        /// The agent that went offline.
        agent_id: AgentId,
    },
}

/// Wrapper around [`PresenceManager`] that manages lifecycle, configuration,
/// and event broadcasting for the x0x agent.
///
/// ## Cache Enrichment
///
/// When the presence event loop receives a beacon from a peer that includes
/// address hints, those addresses are fed back into the ant-quic bootstrap
/// cache via `network::merge_peer_addresses_in_cache`.  This ensures
/// the addresses are available for future NAT traversal even before a direct
/// QUIC connection has been established.
///
/// ## Adaptive Failure Detection
///
/// Each peer's beacon inter-arrival times are tracked in a
/// [`PeerBeaconStats`] sliding window.  The adaptive offline timeout
/// (`mean + 3 × stddev`, clamped to 180 – 600 s) replaces the fixed 900 s TTL
/// blind spot of the legacy heartbeat.
pub struct PresenceWrapper {
    /// The underlying gossip presence manager.
    manager: Arc<PresenceManager>,
    /// Configuration for this presence instance.
    config: PresenceConfig,
    /// Handle to the beacon broadcast task, if running.
    beacon_handle: tokio::sync::Mutex<Option<JoinHandle<()>>>,
    /// Handle to the presence event-loop task, if running.
    event_handle: tokio::sync::Mutex<Option<JoinHandle<()>>>,
    /// Sender for presence events (online/offline notifications).
    event_tx: broadcast::Sender<PresenceEvent>,
    /// Optional bootstrap cache for enriching addresses from presence beacons.
    ///
    /// When `Some`, each `AgentOnline` event feeds the peer's addresses back
    /// into ant-quic's bootstrap cache so they are available for future NAT
    /// traversal without requiring a prior direct connection.
    bootstrap_cache: Option<Arc<ant_quic::BootstrapCache>>,
    /// Per-peer inter-arrival statistics for adaptive failure detection.
    ///
    /// Keyed by gossip [`PeerId`] (which equals the peer's `MachineId`).
    /// Protected by an `Arc<RwLock<…>>` so the event loop can mutate it
    /// without holding the `PresenceWrapper` itself.
    peer_stats: Arc<RwLock<HashMap<PeerId, PeerBeaconStats>>>,
    /// Network node reference for checking active QUIC connections.
    ///
    /// Used by the event loop to populate `PresenceEvent::AgentOnline::reachable`.
    network: Arc<NetworkNode>,
}

impl PresenceWrapper {
    /// Create a new presence wrapper.
    ///
    /// Signs beacons with the ML-DSA-65 keypair that backs `peer_id` (the
    /// machine keypair), creates an empty group context map, and initializes
    /// the underlying `PresenceManager`.
    ///
    /// # Beacon signer binding
    ///
    /// The presence layer rejects a signed beacon unless
    /// `PeerId::from_pubkey(record.signer_pubkey) == sender`. Because the
    /// beacon's `sender` is `peer_id` (the transport/machine peer id), the
    /// signing key MUST be the machine keypair whose public key derives
    /// `peer_id`. Earlier this generated a fresh throwaway keypair, which
    /// meant a node's own beacons failed the signer-binding check (and, before
    /// that check existed, allowed forging a beacon as any peer). Callers pass
    /// the machine keypair bytes via `signing_key_bytes`.
    ///
    /// # Arguments
    ///
    /// * `peer_id` — The local node's gossip `PeerId` (equals the `MachineId`).
    /// * `signing_key_bytes` — `(public, secret)` ML-DSA-65 bytes of the
    ///   keypair that derives `peer_id` (i.e. `machine_keypair().to_bytes()`).
    /// * `network` — Shared handle to the transport layer.
    /// * `config` — Presence configuration (intervals, TTLs, etc.).
    /// * `bootstrap_cache` — Optional bootstrap cache; when `Some`, presence
    ///   beacons enrich the cache with peer addresses.
    ///
    /// # Errors
    ///
    /// Returns [`NetworkError`] if presence initialization fails.
    pub fn new(
        peer_id: PeerId,
        signing_key_bytes: (Vec<u8>, Vec<u8>),
        network: Arc<NetworkNode>,
        config: PresenceConfig,
        bootstrap_cache: Option<Arc<ant_quic::BootstrapCache>>,
    ) -> Result<Self, NetworkError> {
        let (public_key, secret_key) = signing_key_bytes;
        let signing_key =
            saorsa_gossip_identity::MlDsaKeyPair::from_keypair_bytes(public_key, secret_key);

        let global_topic = global_presence_topic();
        let mut initial_groups = HashMap::new();
        initial_groups.insert(global_topic, GroupContext::new(global_topic));
        let groups: Arc<RwLock<HashMap<TopicId, GroupContext>>> =
            Arc::new(RwLock::new(initial_groups));

        let network_for_wrapper = Arc::clone(&network);
        let manager = PresenceManager::new_with_identity(
            peer_id,
            network,
            groups,
            None, // four_words populated later from network status
            signing_key,
        );

        let (event_tx, _) = broadcast::channel(256);

        Ok(Self {
            manager: Arc::new(manager),
            config,
            beacon_handle: tokio::sync::Mutex::new(None),
            event_handle: tokio::sync::Mutex::new(None),
            event_tx,
            bootstrap_cache,
            peer_stats: Arc::new(RwLock::new(HashMap::new())),
            network: network_for_wrapper,
        })
    }

    /// Returns a reference to the underlying [`PresenceManager`].
    pub fn manager(&self) -> &Arc<PresenceManager> {
        &self.manager
    }

    /// Returns the current presence configuration.
    pub fn config(&self) -> &PresenceConfig {
        &self.config
    }

    /// Subscribe to presence events (agent online/offline).
    ///
    /// Returns a broadcast receiver that yields [`PresenceEvent`] values.
    /// Multiple subscribers can exist simultaneously.
    pub fn subscribe_events(&self) -> broadcast::Receiver<PresenceEvent> {
        self.event_tx.subscribe()
    }

    /// Return a snapshot of the current per-peer FOAF routing candidates,
    /// sorted by quality score (descending).
    ///
    /// Each element is `(PeerId, score)` where `score ∈ [0.0, 1.0]`.  Peers
    /// with stable beacon timing score close to 1.0; peers with no history
    /// score 0.5; peers with high jitter score close to 0.0.
    ///
    /// Intended for use by the FOAF random-walk forwarding logic to prefer
    /// well-connected, stable peers as next-hop targets.
    pub async fn foaf_peer_candidates(&self) -> Vec<(PeerId, f64)> {
        let stats = self.peer_stats.read().await;
        let mut candidates: Vec<(PeerId, f64)> = stats
            .iter()
            .map(|(&peer_id, s)| (peer_id, foaf_peer_score(s)))
            .collect();
        // Sort highest score first so callers can take the front of the slice.
        candidates.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        candidates
    }

    /// Start the presence event-emission loop.
    ///
    /// Spawns a background task that polls [`PresenceManager::get_online_peers`]
    /// on the global presence topic every `config.event_poll_interval_secs` seconds
    /// and reconciles the snapshot against the tracked present and grace-window
    /// peer sets:
    /// - Emits [`PresenceEvent::AgentOnline`] for newly-seen peers and for peers
    ///   returning within their adaptive grace window, recording a beacon arrival
    ///   sample in `peer_stats` and feeding address hints into the bootstrap cache
    ///   (if configured) via `network::merge_peer_addresses_in_cache` (with
    ///   self-exclusion).
    /// - Keeps continuously online peers in the present set and refreshes their
    ///   last-present timestamp without adding poll-interval samples.
    /// - Retains absent peers in a grace window until their adaptive offline
    ///   timeout (or `config.adaptive_timeout_fallback_secs` with fewer than two
    ///   samples) elapses since they were last observed present.
    /// - Emits [`PresenceEvent::AgentOffline`] and evicts `peer_stats` once a
    ///   peer's grace window expires, or immediately when absent grace-window
    ///   peers are evicted to enforce the `peer_stats` cap
    ///   (`MAX_PEER_STATS_ENTRIES`).
    ///
    /// PeerIds are resolved to [`AgentId`]s using the identity discovery cache
    /// and remembered while the peer remains tracked so delayed `AgentOffline`
    /// events retain the resolved `AgentId` even if the cache entry expires
    /// during the grace window, unless the cached `AgentId` has since moved to
    /// a different machine. Peers that have never resolved fall back to an
    /// `AgentId` derived from their raw bytes (see
    /// [`presence_record_to_discovered_agent`]).
    ///
    /// If the event loop is already running this is a no-op.
    pub async fn start_event_loop(&self, cache: Arc<RwLock<HashMap<AgentId, DiscoveredAgent>>>) {
        let mut guard = self.event_handle.lock().await;
        // Already running — don't spawn again.
        if guard.is_some() {
            return;
        }

        let manager = Arc::clone(&self.manager);
        let event_tx = self.event_tx.clone();
        let poll_interval = tokio::time::Duration::from_secs(self.config.event_poll_interval_secs);
        let topic = global_presence_topic();
        let bootstrap_cache = self.bootstrap_cache.clone();
        let peer_stats = Arc::clone(&self.peer_stats);
        let adaptive_fallback = self.config.adaptive_timeout_fallback_secs;
        let network = Arc::clone(&self.network);

        let handle = tokio::spawn(async move {
            let mut poll_state = PresencePollState::default();

            loop {
                tokio::time::sleep(poll_interval).await;

                let now_secs = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);

                let current_peers = manager.get_online_peers(topic).await;
                let current: HashSet<PeerId> = current_peers.iter().copied().collect();

                let delta = {
                    let mut stats_guard = peer_stats.write().await;
                    reconcile_presence_poll(
                        &mut poll_state,
                        current,
                        &mut stats_guard,
                        now_secs,
                        adaptive_fallback,
                        MAX_PEER_STATS_ENTRIES,
                    )
                };

                emit_presence_poll_delta(
                    &mut poll_state,
                    delta,
                    &cache,
                    bootstrap_cache.as_deref(),
                    &network,
                    &event_tx,
                )
                .await;
            }
        });

        *guard = Some(handle);
    }

    /// Shut down the presence system.
    ///
    /// Aborts both the wrapper-owned beacon broadcast task and the event-loop
    /// task if running, AND stops the `PresenceManager`-owned beacon task
    /// (started via `manager().start_beacons()`), which the wrapper handles do
    /// not cover (issue #116: that manager task otherwise survives shutdown).
    /// Safe to call multiple times.
    pub async fn shutdown(&self) {
        let mut beacon = self.beacon_handle.lock().await;
        if let Some(h) = beacon.take() {
            h.abort();
        }
        let mut event = self.event_handle.lock().await;
        if let Some(h) = event.take() {
            h.abort();
        }
        // Stop the manager-owned beacon task. It signals + joins its own task
        // (with an internal 5s timeout); a timeout/error here is non-fatal to
        // shutdown — log and continue rather than block teardown.
        if let Err(e) = self.manager().stop_beacons().await {
            tracing::debug!("PresenceManager stop_beacons during shutdown: {e}");
        }
    }
}

#[derive(Default)]
struct PresencePollState {
    present: HashSet<PeerId>,
    grace: HashSet<PeerId>,
    resolved_agents: HashMap<PeerId, AgentId>,
    offline_only: HashSet<PeerId>,
}

struct PresencePollDelta {
    online: Vec<PeerId>,
    offline: Vec<PeerId>,
}

fn shrink_hash_map<K: Eq + std::hash::Hash, V>(map: &mut HashMap<K, V>) {
    if map.capacity() <= SHRINK_CAPACITY_FLOOR {
        return;
    }
    if map.is_empty() {
        map.shrink_to_fit();
    } else if map.len() <= map.capacity() / 4 {
        map.shrink_to(map.len().saturating_mul(2).max(SHRINK_CAPACITY_FLOOR));
    }
}

fn shrink_hash_set<T: Eq + std::hash::Hash>(set: &mut HashSet<T>) {
    if set.capacity() <= SHRINK_CAPACITY_FLOOR {
        return;
    }
    if set.is_empty() {
        set.shrink_to_fit();
    } else if set.len() <= set.capacity() / 4 {
        set.shrink_to(set.len().saturating_mul(2).max(SHRINK_CAPACITY_FLOOR));
    }
}

async fn emit_presence_poll_delta(
    state: &mut PresencePollState,
    delta: PresencePollDelta,
    cache: &RwLock<HashMap<AgentId, DiscoveredAgent>>,
    bootstrap_cache: Option<&ant_quic::BootstrapCache>,
    network: &NetworkNode,
    event_tx: &broadcast::Sender<PresenceEvent>,
) {
    let has_tracked_peers = !state.present.is_empty() || !state.grace.is_empty();
    let has_delta = !delta.online.is_empty() || !delta.offline.is_empty();
    if !has_tracked_peers && !has_delta {
        return;
    }

    let (online_entries, offline_agents) = {
        let cache_snapshot = cache.read().await;
        let mut cache_by_peer: HashMap<PeerId, (AgentId, u64)> = HashMap::new();
        if !cache_snapshot.is_empty() {
            state.resolved_agents.retain(|peer, agent_id| {
                let Some(entry) = cache_snapshot.get(agent_id) else {
                    return true;
                };
                // Rendezvous hints cache a zero machine ID, meaning unknown, not moved.
                if entry.machine_id == MachineId([0; 32]) {
                    state.offline_only.insert(*peer);
                    return true;
                }
                entry.machine_id == MachineId(*peer.as_bytes())
            });
            let online_set: HashSet<PeerId> = if delta.online.is_empty() {
                HashSet::new()
            } else {
                delta.online.iter().copied().collect()
            };
            let offline_set: HashSet<PeerId> = if delta.offline.is_empty() {
                HashSet::new()
            } else {
                delta.offline.iter().copied().collect()
            };
            for entry in cache_snapshot.values() {
                let peer = PeerId::new(entry.machine_id.0);
                if state.present.contains(&peer)
                    || state.grace.contains(&peer)
                    || online_set.contains(&peer)
                    || offline_set.contains(&peer)
                {
                    cache_by_peer
                        .entry(peer)
                        .and_modify(|(best_id, best_last_seen)| {
                            if (entry.last_seen, entry.agent_id.0) > (*best_last_seen, best_id.0) {
                                *best_id = entry.agent_id;
                                *best_last_seen = entry.last_seen;
                            }
                        })
                        .or_insert((entry.agent_id, entry.last_seen));
                }
            }
            for (&peer, &(agent_id, _)) in &cache_by_peer {
                if state.present.contains(&peer) || state.grace.contains(&peer) {
                    state.resolved_agents.insert(peer, agent_id);
                    state.offline_only.remove(&peer);
                }
            }
        }
        // An ID whose machine is unknown may name a departed peer, never a returning one.
        for peer in &delta.online {
            if state.offline_only.remove(peer) {
                state.resolved_agents.remove(peer);
            }
        }

        let online_entries: Vec<(PeerId, AgentId, Vec<std::net::SocketAddr>)> = delta
            .online
            .into_iter()
            .map(|peer| {
                let agent_id = cache_by_peer
                    .get(&peer)
                    .map(|&(id, _)| id)
                    .or_else(|| state.resolved_agents.get(&peer).copied())
                    .unwrap_or_else(|| AgentId(*peer.as_bytes()));
                let socket_addrs = cache_snapshot
                    .get(&agent_id)
                    .filter(|e| e.machine_id == MachineId(*peer.as_bytes()))
                    .map(|e| e.addresses.clone())
                    .unwrap_or_default();
                (peer, agent_id, socket_addrs)
            })
            .collect();
        let offline_agents: Vec<AgentId> = delta
            .offline
            .into_iter()
            .map(|peer| {
                let remembered = state.resolved_agents.remove(&peer);
                cache_by_peer
                    .get(&peer)
                    .map(|&(id, _)| id)
                    .or(remembered)
                    .unwrap_or_else(|| AgentId(*peer.as_bytes()))
            })
            .collect();
        (online_entries, offline_agents)
    };

    state
        .resolved_agents
        .retain(|peer, _| state.present.contains(peer) || state.grace.contains(peer));
    shrink_hash_map(&mut state.resolved_agents);
    state
        .offline_only
        .retain(|peer| state.resolved_agents.contains_key(peer));
    shrink_hash_set(&mut state.offline_only);

    if online_entries.is_empty() && offline_agents.is_empty() {
        return;
    }

    let connected_peers: HashSet<ant_quic::PeerId> = if online_entries.is_empty() {
        HashSet::new()
    } else {
        network.connected_peers().await.into_iter().collect()
    };
    let own_peer_id = network.peer_id();
    let mut emitted = 0usize;

    for (peer, agent_id, socket_addrs) in online_entries {
        if emitted > 0 && emitted.is_multiple_of(EVENT_BURST_YIELD_INTERVAL) {
            tokio::task::yield_now().await;
        }
        if let Some(bc) = bootstrap_cache {
            if !socket_addrs.is_empty() {
                let ant_peer_id = ant_quic::PeerId(*peer.as_bytes());
                if ant_peer_id != own_peer_id {
                    crate::network::merge_peer_addresses_in_cache(
                        bc,
                        ant_peer_id,
                        socket_addrs.clone(),
                        ant_quic::PeerSource::Merge,
                    )
                    .await;
                }
            }
        }

        let addresses: Vec<String> = socket_addrs.iter().map(|a| a.to_string()).collect();
        let ant_peer_id_for_check = ant_quic::PeerId(*peer.as_bytes());
        let reachable = Some(connected_peers.contains(&ant_peer_id_for_check));

        if event_tx
            .send(PresenceEvent::AgentOnline {
                agent_id,
                addresses,
                reachable,
            })
            .is_err()
        {
            tracing::debug!(
                ?agent_id,
                "AgentOnline event dropped: no active subscribers"
            );
        }
        emitted += 1;
    }

    for agent_id in offline_agents {
        if emitted > 0 && emitted.is_multiple_of(EVENT_BURST_YIELD_INTERVAL) {
            tokio::task::yield_now().await;
        }
        if event_tx
            .send(PresenceEvent::AgentOffline { agent_id })
            .is_err()
        {
            tracing::debug!(
                ?agent_id,
                "AgentOffline event dropped: no active subscribers"
            );
        }
        emitted += 1;
    }
}

fn reconcile_presence_poll(
    state: &mut PresencePollState,
    current: HashSet<PeerId>,
    peer_stats: &mut HashMap<PeerId, PeerBeaconStats>,
    now_secs: u64,
    adaptive_fallback: u64,
    max_peer_stats: usize,
) -> PresencePollDelta {
    let mut online = Vec::new();
    for &peer in &current {
        if state.present.contains(&peer) {
            if let Some(stats) = peer_stats.get_mut(&peer) {
                stats.mark_present(now_secs);
            }
        } else {
            peer_stats.entry(peer).or_default().record(now_secs);
            online.push(peer);
        }
    }

    let mut next_grace = HashSet::new();
    let mut offline = Vec::new();
    for &peer in state.present.iter().chain(state.grace.iter()) {
        if current.contains(&peer) {
            continue;
        }
        let keep = peer_stats.get(&peer).is_some_and(|stats| {
            let timeout = stats.adaptive_timeout_secs(adaptive_fallback);
            let last_observed = stats.last_observed().unwrap_or(0);
            now_secs.saturating_sub(last_observed) < timeout
        });
        if keep {
            next_grace.insert(peer);
        } else {
            peer_stats.remove(&peer);
            offline.push(peer);
        }
    }

    peer_stats.retain(|peer, _| current.contains(peer) || next_grace.contains(peer));
    if peer_stats.len() > max_peer_stats {
        let excess = peer_stats.len() - max_peer_stats;
        let mut order: Vec<(bool, u64, usize, PeerId)> = peer_stats
            .iter()
            .map(|(&peer, stats)| {
                (
                    current.contains(&peer),
                    stats.last_observed().unwrap_or(0),
                    stats.sample_count(),
                    peer,
                )
            })
            .collect();
        order.sort_unstable_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.2.cmp(&b.2))
                .then_with(|| a.3.as_bytes().cmp(b.3.as_bytes()))
        });
        for (_, _, _, peer) in order.into_iter().take(excess) {
            peer_stats.remove(&peer);
            if next_grace.remove(&peer) {
                offline.push(peer);
            }
        }
    }

    state.present = current;
    state.grace = next_grace;

    shrink_hash_map(peer_stats);
    shrink_hash_set(&mut state.present);
    shrink_hash_set(&mut state.grace);

    PresencePollDelta { online, offline }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{AgentId, MachineId};
    use crate::DiscoveredAgent;
    use std::collections::HashMap;

    fn make_discovered_agent(agent_id: AgentId, machine_id: MachineId) -> DiscoveredAgent {
        DiscoveredAgent {
            self_name: None,
            agent_id,
            machine_id,
            user_id: None,
            addresses: vec!["127.0.0.1:5000".parse().unwrap()],
            announced_at: 1000,
            last_seen: 1000,
            machine_public_key: vec![1u8; 32],
            nat_type: None,
            can_receive_direct: None,
            is_relay: None,
            is_coordinator: None,
            reachable_via: Vec::new(),
            relay_candidates: Vec::new(),
            cert_not_after: None,
            agent_certificate: None,
            agent_public_key: Vec::new(),
            cert_digest: None,
        }
    }

    // ── Existing tests ────────────────────────────────────────────────────────

    #[test]
    fn test_global_presence_topic_is_deterministic() {
        let t1 = global_presence_topic();
        let t2 = global_presence_topic();
        assert_eq!(t1, t2, "global_presence_topic must be deterministic");
    }

    #[tokio::test]
    async fn test_presence_wrapper_joins_global_presence_topic() {
        let config = crate::network::NetworkConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            bootstrap_nodes: Vec::new(),
            mdns_enabled: false,
            ..crate::network::NetworkConfig::default()
        };
        let network = crate::network::NetworkNode::new(config, None, None)
            .await
            .unwrap();
        // Use a consistent (peer_id, signing key) pair so the signer binding
        // holds: peer_id is derived from the keypair we sign beacons with.
        let signing = saorsa_gossip_identity::MlDsaKeyPair::generate().unwrap();
        let peer_id = signing.peer_id();
        let wrapper = PresenceWrapper::new(
            peer_id,
            (signing.public_key().to_vec(), signing.secret_key().to_vec()),
            std::sync::Arc::new(network),
            PresenceConfig::default(),
            None,
        )
        .unwrap();

        let groups = wrapper.manager().get_groups().await;
        assert!(
            groups.contains(&global_presence_topic()),
            "global presence topic must be joined so beacon loop emits Bulk traffic"
        );
    }

    #[test]
    fn test_peer_to_agent_id_found() {
        let machine_bytes = [42u8; 32];
        let machine_id = MachineId(machine_bytes);
        let agent_id = AgentId([7u8; 32]);
        let peer_id = PeerId::new(machine_bytes);

        let mut cache = HashMap::new();
        cache.insert(agent_id, make_discovered_agent(agent_id, machine_id));

        let result = peer_to_agent_id(peer_id, &cache);
        assert_eq!(result, Some(agent_id));
    }

    #[test]
    fn test_peer_to_agent_id_not_found() {
        let cache: HashMap<AgentId, DiscoveredAgent> = HashMap::new();
        let peer_id = PeerId::new([1u8; 32]);
        assert_eq!(peer_to_agent_id(peer_id, &cache), None);
    }

    #[test]
    fn test_parse_addr_hints_valid() {
        // parse_addr_hints is the inbound defence for presence beacons — it
        // deliberately drops non-globally-advertisable addresses (loopback,
        // RFC1918, ULA, link-local, CGNAT, port-0). See is_publicly_advertisable.
        let hints = vec!["1.2.3.4:5000".to_string(), "[2001:db8::1]:5001".to_string()];
        let addrs = parse_addr_hints(&hints);
        assert_eq!(addrs.len(), 2, "two globally-advertisable hints survive");
    }

    #[test]
    fn test_parse_addr_hints_invalid_skipped() {
        let hints = vec!["not-an-addr".to_string(), "1.2.3.4:5000".to_string()];
        let addrs = parse_addr_hints(&hints);
        assert_eq!(
            addrs.len(),
            1,
            "unparseable hints are dropped, parseable global hints survive"
        );
    }

    #[test]
    fn test_parse_addr_hints_drops_non_global_scopes() {
        // Regression guard: older peers still ship loopback / RFC1918 / ULA
        // in presence beacons. We must filter them out on receive so the
        // discovery cache never points at unreachable LAN addresses.
        let hints = vec![
            "127.0.0.1:5000".to_string(),
            "10.1.2.3:5000".to_string(),
            "192.168.1.5:5000".to_string(),
            "[fd00::1]:5000".to_string(),
            "[::1]:5000".to_string(),
            "1.2.3.4:5000".to_string(),
        ];
        let addrs = parse_addr_hints(&hints);
        assert_eq!(
            addrs.len(),
            1,
            "only the global v4 entry survives the scope filter"
        );
        assert_eq!(addrs[0].to_string(), "1.2.3.4:5000");
    }

    #[test]
    fn test_presence_record_to_discovered_agent_cache_hit() {
        use saorsa_gossip_types::PresenceRecord;

        let machine_bytes = [10u8; 32];
        let machine_id = MachineId(machine_bytes);
        let agent_id = AgentId([20u8; 32]);
        let peer_id = PeerId::new(machine_bytes);

        let mut cache = HashMap::new();
        cache.insert(agent_id, make_discovered_agent(agent_id, machine_id));

        // Create a non-expired presence record.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        // Use a globally-advertisable hint: the inbound filter now drops
        // RFC1918 entries so the test must use a global v4.
        let record = PresenceRecord::new([0u8; 32], vec!["1.2.3.4:5000".to_string()], 300);
        // record.expires = now + 300

        let result = presence_record_to_discovered_agent(peer_id, &record, &cache);
        assert!(
            result.is_some(),
            "Should return Some for non-expired record"
        );
        let da = result.unwrap();
        assert_eq!(da.agent_id, agent_id, "Should use cached agent_id");
        // Addresses should be updated from the presence record.
        assert_eq!(da.addresses.len(), 1);
        // machine_public_key should be preserved from cache (non-empty), while
        // liveness should be refreshed from the beacon timestamp.
        assert!(!da.machine_public_key.is_empty());
        assert!(da.last_seen >= now);
    }

    #[test]
    fn test_presence_record_to_discovered_agent_fallback() {
        use saorsa_gossip_types::PresenceRecord;

        let peer_bytes = [99u8; 32];
        let peer_id = PeerId::new(peer_bytes);
        let cache: HashMap<AgentId, DiscoveredAgent> = HashMap::new();

        let record = PresenceRecord::new([0u8; 32], vec!["10.0.0.1:5000".to_string()], 300);

        let result = presence_record_to_discovered_agent(peer_id, &record, &cache);
        assert!(result.is_some(), "Fallback should produce an entry");
        let da = result.unwrap();
        // Fallback: AgentId equals PeerId bytes.
        assert_eq!(da.agent_id.0, peer_bytes);
        // machine_public_key is empty in fallback.
        assert!(da.machine_public_key.is_empty());
    }

    #[test]
    fn test_presence_record_to_discovered_agent_expired() {
        use saorsa_gossip_types::PresenceRecord;

        let peer_id = PeerId::new([1u8; 32]);
        let cache: HashMap<AgentId, DiscoveredAgent> = HashMap::new();

        // Create an already-expired record (expires in the past).
        let mut record = PresenceRecord::new([0u8; 32], vec![], 1);
        // Force expires to 0 (past).
        record.expires = 0;

        let result = presence_record_to_discovered_agent(peer_id, &record, &cache);
        assert!(result.is_none(), "Expired record should return None");
    }

    // ── Phase 1.4: PeerBeaconStats tests ─────────────────────────────────────

    #[test]
    fn test_peer_beacon_stats_single_sample_uses_fallback() {
        let mut stats = PeerBeaconStats::new();
        stats.record(1_000);

        // Only one sample — not enough for inter-arrival computation.
        assert!(
            stats.inter_arrival_stats().is_none(),
            "Single sample must return None from inter_arrival_stats"
        );

        let fallback = 300_u64;
        assert_eq!(
            stats.adaptive_timeout_secs(fallback),
            fallback,
            "adaptive_timeout_secs must return fallback when < 2 samples"
        );
    }

    #[test]
    fn test_peer_beacon_stats_two_samples_produces_stats() {
        let mut stats = PeerBeaconStats::new();
        stats.record(1_000);
        stats.record(1_030); // 30 s interval

        let result = stats.inter_arrival_stats();
        assert!(result.is_some(), "Two samples should produce stats");

        let (mean, stddev) = result.unwrap();
        assert!(
            (mean - 30.0).abs() < 0.001,
            "Mean should be 30 s, got {mean}"
        );
        assert!(
            stddev < 0.001,
            "Stddev should be 0 for single interval, got {stddev}"
        );

        // Timeout: 30 + 3*0 = 30, clamped to floor 180.
        let timeout = stats.adaptive_timeout_secs(300);
        assert_eq!(
            timeout, 180,
            "Timeout should be clamped to floor 180, got {timeout}"
        );
    }

    #[test]
    fn test_peer_beacon_stats_high_jitter_ceiling() {
        let mut stats = PeerBeaconStats::new();
        // Very irregular beacons: 10 s, 500 s, 10 s, 500 s …
        let times: Vec<u64> = vec![0, 10, 510, 520, 1020, 1030, 1530, 1540];
        for t in times {
            stats.record(t);
        }

        let (mean, stddev) = stats.inter_arrival_stats().expect("Should have stats");
        let raw = mean + 3.0 * stddev;
        // raw should be large enough to hit the ceiling.
        assert!(
            raw > ADAPTIVE_TIMEOUT_CEILING_SECS,
            "Raw timeout {raw} should exceed ceiling"
        );

        let timeout = stats.adaptive_timeout_secs(300);
        assert_eq!(
            timeout, 600,
            "Timeout should be clamped to ceiling 600, got {timeout}"
        );
    }

    #[test]
    fn test_peer_beacon_stats_steady_beacons_floor() {
        let mut stats = PeerBeaconStats::new();
        // Very frequent, perfectly regular beacons: every 5 s.
        for i in 0..10_u64 {
            stats.record(i * 5);
        }

        let (mean, stddev) = stats.inter_arrival_stats().expect("Should have stats");
        assert!((mean - 5.0).abs() < 0.001, "Mean should be 5 s, got {mean}");
        assert!(stddev < 0.001, "Stddev should be ~0, got {stddev}");

        // 5 + 3*0 = 5, clamped to floor 180.
        let timeout = stats.adaptive_timeout_secs(300);
        assert_eq!(
            timeout, 180,
            "Timeout should be at floor 180 for steady beacons, got {timeout}"
        );
    }

    #[test]
    fn test_peer_beacon_stats_window_capped() {
        let mut stats = PeerBeaconStats::new();
        // Record 15 samples — only the last INTER_ARRIVAL_WINDOW should remain.
        for i in 0..15_u64 {
            stats.record(i * 30);
        }
        assert_eq!(
            stats.last_seen.len(),
            INTER_ARRIVAL_WINDOW,
            "Window should be capped at INTER_ARRIVAL_WINDOW"
        );
    }

    // ── Phase 1.4: foaf_peer_score tests ─────────────────────────────────────

    #[test]
    fn test_foaf_peer_score_no_stats_returns_neutral() {
        let stats = PeerBeaconStats::new();
        let score = foaf_peer_score(&stats);
        assert!(
            (score - 0.5).abs() < 0.001,
            "No-stats score should be 0.5, got {score}"
        );
    }

    #[test]
    fn test_foaf_peer_score_stable_peer_high_score() {
        let mut stats = PeerBeaconStats::new();
        // Perfect 30-second beacons → stddev = 0 → score = 1/(1+0) = 1.0
        for i in 0..5_u64 {
            stats.record(i * 30);
        }
        let score = foaf_peer_score(&stats);
        assert!(
            score > 0.99,
            "Stable peer should score close to 1.0, got {score}"
        );
    }

    #[test]
    fn test_foaf_peer_score_jittery_peer_lower_score() {
        let mut stats_stable = PeerBeaconStats::new();
        let mut stats_jittery = PeerBeaconStats::new();

        for i in 0..5_u64 {
            stats_stable.record(i * 30);
        }
        // Highly irregular beacons.
        for t in [0_u64, 5, 300, 310, 900] {
            stats_jittery.record(t);
        }

        let score_stable = foaf_peer_score(&stats_stable);
        let score_jittery = foaf_peer_score(&stats_jittery);

        assert!(
            score_stable > score_jittery,
            "Stable peer ({score_stable}) should score higher than jittery ({score_jittery})"
        );
    }

    #[test]
    fn test_foaf_peer_score_always_in_range() {
        // Verify score is always [0, 1] for arbitrary inputs.
        let scenarios: Vec<Vec<u64>> = vec![
            vec![],
            vec![0],
            vec![0, 1],
            vec![0, 1_000_000],
            vec![0, 30, 60, 90, 120],
        ];
        for times in scenarios {
            let mut stats = PeerBeaconStats::new();
            for t in times {
                stats.record(t);
            }
            let score = foaf_peer_score(&stats);
            assert!(
                (0.0..=1.0).contains(&score),
                "Score {score} out of [0,1] range"
            );
        }
    }

    // ── Phase 1.4: PresenceConfig default tests ───────────────────────────────

    #[test]
    fn test_presence_config_adaptive_fallback_default() {
        let cfg = PresenceConfig::default();
        assert_eq!(
            cfg.adaptive_timeout_fallback_secs, 300,
            "Default adaptive fallback should be 300 s"
        );
    }

    #[test]
    fn test_presence_config_legacy_coexistence_default_true() {
        let cfg = PresenceConfig::default();
        assert!(
            cfg.legacy_coexistence_mode,
            "Legacy coexistence must be enabled by default"
        );
    }

    // ── Phase 1.5: filter_by_trust tests ─────────────────────────────────────

    fn make_temp_contact_store() -> (crate::contacts::ContactStore, tempfile::TempDir) {
        let tmp = tempfile::TempDir::new().unwrap();
        let store = crate::contacts::ContactStore::new(tmp.path().join("contacts.json"));
        (store, tmp)
    }

    #[test]
    fn test_filter_by_trust_blocks_blocked_agents() {
        let (mut store, _tmp) = make_temp_contact_store();
        let blocked_id = AgentId([2u8; 32]);
        let blocked_machine = MachineId([22u8; 32]);
        let allowed_id = AgentId([3u8; 32]);
        let allowed_machine = MachineId([33u8; 32]);

        store.set_trust(&blocked_id, crate::contacts::TrustLevel::Blocked);

        let agents = vec![
            make_discovered_agent(blocked_id, blocked_machine),
            make_discovered_agent(allowed_id, allowed_machine),
        ];

        let filtered = filter_by_trust(agents, &store, PresenceVisibility::Network);
        // Blocked agent must be removed; unknown-trust agent must remain.
        assert_eq!(filtered.len(), 1, "Blocked agent must be filtered out");
        assert_eq!(
            filtered[0].agent_id, allowed_id,
            "Non-blocked agent must survive filtering"
        );
    }

    #[test]
    fn test_filter_by_trust_passes_trusted_agents() {
        let (mut store, _tmp) = make_temp_contact_store();
        let trusted_id = AgentId([4u8; 32]);
        let trusted_machine = MachineId([44u8; 32]);

        store.set_trust(&trusted_id, crate::contacts::TrustLevel::Trusted);

        let agents = vec![make_discovered_agent(trusted_id, trusted_machine)];
        let filtered = filter_by_trust(agents, &store, PresenceVisibility::Network);
        assert_eq!(filtered.len(), 1, "Trusted agent must not be filtered");
    }

    #[test]
    fn test_filter_by_trust_passes_unknown_agents() {
        let (store, _tmp) = make_temp_contact_store();
        // Agent is not in the store at all (Unknown trust).
        let unknown_id = AgentId([5u8; 32]);
        let unknown_machine = MachineId([55u8; 32]);

        let agents = vec![make_discovered_agent(unknown_id, unknown_machine)];
        let filtered = filter_by_trust(agents, &store, PresenceVisibility::Network);
        assert_eq!(
            filtered.len(),
            1,
            "Unknown-trust agent must pass Network visibility filter"
        );
    }

    #[test]
    fn test_filter_by_trust_social_keeps_only_known_or_trusted() {
        let (mut store, _tmp) = make_temp_contact_store();
        let trusted_id = AgentId([6u8; 32]);
        let trusted_machine = MachineId([66u8; 32]);
        let known_id = AgentId([7u8; 32]);
        let known_machine = MachineId([77u8; 32]);
        let unknown_id = AgentId([8u8; 32]);
        let unknown_machine = MachineId([88u8; 32]);

        store.set_trust(&trusted_id, crate::contacts::TrustLevel::Trusted);
        store.set_trust(&known_id, crate::contacts::TrustLevel::Known);

        let agents = vec![
            make_discovered_agent(trusted_id, trusted_machine),
            make_discovered_agent(known_id, known_machine),
            make_discovered_agent(unknown_id, unknown_machine),
        ];
        let filtered = filter_by_trust(agents, &store, PresenceVisibility::Social);
        // Social visibility: only Known + Trusted pass.
        assert_eq!(
            filtered.len(),
            2,
            "Social filter must keep only Known/Trusted agents"
        );
        let ids: Vec<_> = filtered.iter().map(|a| a.agent_id).collect();
        assert!(ids.contains(&trusted_id), "Trusted must pass Social filter");
        assert!(ids.contains(&known_id), "Known must pass Social filter");
    }

    // ── Phase 1.5: foaf_peer_score ordering tests ─────────────────────────────

    #[test]
    fn test_foaf_peer_score_empty_stats_is_neutral() {
        let empty = PeerBeaconStats::new();
        let score = foaf_peer_score(&empty);
        // No inter-arrival data → neutral score of 0.5
        assert!(
            (score - 0.5_f64).abs() < f64::EPSILON,
            "Empty stats must return neutral score 0.5, got {score}"
        );
    }

    #[test]
    fn test_foaf_peer_score_stable_beats_jittery() {
        let base = 1_000_000_u64;

        // Stable: constant 30 s interval
        let mut stable = PeerBeaconStats::new();
        for i in 0..10_u64 {
            stable.record(base + i * 30);
        }
        let stable_score = foaf_peer_score(&stable);

        // Jittery: highly variable interval
        let mut jittery = PeerBeaconStats::new();
        for i in 0..10_u64 {
            jittery.record(base + i * i * 15 + i * 30);
        }
        let jittery_score = foaf_peer_score(&jittery);

        assert!(
            stable_score >= jittery_score,
            "Stable peer score ({stable_score}) must be >= jittery peer score ({jittery_score})"
        );
    }

    #[test]
    fn test_foaf_peer_score_sorted_ordering() {
        // Build a small set of stats and verify sort order matches the scoring function.
        let base = 1_000_000_u64;

        let mut very_stable = PeerBeaconStats::new();
        for i in 0..10_u64 {
            very_stable.record(base + i * 30);
        }

        let mut moderate = PeerBeaconStats::new();
        for i in 0..10_u64 {
            moderate.record(base + i * 60 + (i % 3) * 10);
        }

        let mut chaotic = PeerBeaconStats::new();
        for i in 0..10_u64 {
            chaotic.record(base + i * i * 20);
        }

        let s_vs = foaf_peer_score(&very_stable);
        let s_m = foaf_peer_score(&moderate);
        let s_c = foaf_peer_score(&chaotic);

        // All scores in [0, 1]
        for &s in &[s_vs, s_m, s_c] {
            assert!(
                (0.0_f64..=1.0_f64).contains(&s),
                "Score {s} must be in [0.0, 1.0]"
            );
        }
        // Most-stable should score highest
        assert!(
            s_vs >= s_c,
            "Very stable ({s_vs}) must beat chaotic ({s_c})"
        );
    }

    fn peer_id_from_u32(n: u32) -> PeerId {
        let mut bytes = [0u8; 32];
        bytes[..4].copy_from_slice(&n.to_be_bytes());
        PeerId::new(bytes)
    }

    #[test]
    fn test_peer_stats_evicted_after_adaptive_timeout_grace_window() {
        let peer = peer_id_from_u32(1);
        let mut state = PresencePollState::default();
        let mut peer_stats = HashMap::new();

        let delta = reconcile_presence_poll(
            &mut state,
            HashSet::from([peer]),
            &mut peer_stats,
            1_000,
            300,
            MAX_PEER_STATS_ENTRIES,
        );
        assert_eq!(delta.online, vec![peer]);
        assert!(delta.offline.is_empty());
        assert!(peer_stats.contains_key(&peer));

        let delta = reconcile_presence_poll(
            &mut state,
            HashSet::new(),
            &mut peer_stats,
            1_200,
            300,
            MAX_PEER_STATS_ENTRIES,
        );
        assert!(delta.online.is_empty());
        assert!(delta.offline.is_empty());
        assert!(
            state.grace.contains(&peer),
            "peer inside adaptive-timeout grace window must remain tracked"
        );
        assert!(state.present.is_empty());
        assert!(peer_stats.contains_key(&peer));

        let delta = reconcile_presence_poll(
            &mut state,
            HashSet::new(),
            &mut peer_stats,
            1_300,
            300,
            MAX_PEER_STATS_ENTRIES,
        );
        assert!(delta.online.is_empty());
        assert_eq!(delta.offline, vec![peer]);
        assert!(state.present.is_empty());
        assert!(state.grace.is_empty());
        assert!(
            peer_stats.is_empty(),
            "peer_stats must evict the peer once its adaptive timeout elapses"
        );
    }

    #[test]
    fn test_peer_reappearing_within_grace_window_emits_online_and_refreshes_stats() {
        let peer = peer_id_from_u32(2);
        let mut state = PresencePollState::default();
        let mut peer_stats = HashMap::new();

        let delta = reconcile_presence_poll(
            &mut state,
            HashSet::from([peer]),
            &mut peer_stats,
            1_000,
            300,
            MAX_PEER_STATS_ENTRIES,
        );
        assert_eq!(delta.online, vec![peer]);

        let delta = reconcile_presence_poll(
            &mut state,
            HashSet::new(),
            &mut peer_stats,
            1_200,
            300,
            MAX_PEER_STATS_ENTRIES,
        );
        assert!(delta.offline.is_empty());
        assert!(state.grace.contains(&peer));

        let delta = reconcile_presence_poll(
            &mut state,
            HashSet::from([peer]),
            &mut peer_stats,
            1_250,
            300,
            MAX_PEER_STATS_ENTRIES,
        );
        assert_eq!(
            delta.online,
            vec![peer],
            "peer returning within grace window must still emit AgentOnline to wake retry consumers"
        );
        assert!(delta.offline.is_empty());
        assert!(state.present.contains(&peer));
        assert!(state.grace.is_empty());
        assert_eq!(peer_stats[&peer].last_seen(), Some(1_250));
        assert_eq!(peer_stats[&peer].adaptive_timeout_secs(300), 250);

        let delta = reconcile_presence_poll(
            &mut state,
            HashSet::new(),
            &mut peer_stats,
            1_350,
            300,
            MAX_PEER_STATS_ENTRIES,
        );
        assert!(
            delta.offline.is_empty(),
            "returning at t=1250 must refresh grace window so t=1350 is not offline"
        );
        assert!(state.grace.contains(&peer));
        assert!(peer_stats.contains_key(&peer));

        let delta = reconcile_presence_poll(
            &mut state,
            HashSet::new(),
            &mut peer_stats,
            1_499,
            300,
            MAX_PEER_STATS_ENTRIES,
        );
        assert!(delta.offline.is_empty());
        assert!(state.grace.contains(&peer));

        let delta = reconcile_presence_poll(
            &mut state,
            HashSet::new(),
            &mut peer_stats,
            1_500,
            300,
            MAX_PEER_STATS_ENTRIES,
        );
        assert_eq!(delta.offline, vec![peer]);
        assert!(state.present.is_empty());
        assert!(state.grace.is_empty());
        assert!(peer_stats.is_empty());
    }

    #[tokio::test]
    async fn test_grace_window_return_emits_agent_online_event() {
        let config = crate::network::NetworkConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            bootstrap_nodes: Vec::new(),
            mdns_enabled: false,
            ..crate::network::NetworkConfig::default()
        };
        let network = crate::network::NetworkNode::new(config, None, None)
            .await
            .unwrap();
        let signing = saorsa_gossip_identity::MlDsaKeyPair::generate().unwrap();
        let wrapper = PresenceWrapper::new(
            signing.peer_id(),
            (signing.public_key().to_vec(), signing.secret_key().to_vec()),
            Arc::new(network),
            PresenceConfig::default(),
            None,
        )
        .unwrap();

        let peer = peer_id_from_u32(77);
        let agent_id = AgentId([77u8; 32]);
        let mut cache_map = HashMap::new();
        cache_map.insert(
            agent_id,
            make_discovered_agent(agent_id, MachineId(*peer.as_bytes())),
        );
        let cache = RwLock::new(cache_map);

        let mut rx = wrapper.subscribe_events();
        let mut state = PresencePollState::default();

        async fn run_poll(
            state: &mut PresencePollState,
            current: HashSet<PeerId>,
            now_secs: u64,
            wrapper: &PresenceWrapper,
            cache: &RwLock<HashMap<AgentId, DiscoveredAgent>>,
        ) {
            let delta = {
                let mut stats = wrapper.peer_stats.write().await;
                reconcile_presence_poll(
                    state,
                    current,
                    &mut stats,
                    now_secs,
                    wrapper.config.adaptive_timeout_fallback_secs,
                    MAX_PEER_STATS_ENTRIES,
                )
            };
            emit_presence_poll_delta(
                state,
                delta,
                cache,
                wrapper.bootstrap_cache.as_deref(),
                &wrapper.network,
                &wrapper.event_tx,
            )
            .await;
        }

        run_poll(&mut state, HashSet::from([peer]), 1_000, &wrapper, &cache).await;
        match rx.try_recv() {
            Ok(PresenceEvent::AgentOnline {
                agent_id: got,
                addresses,
                reachable,
            }) => {
                assert_eq!(got, agent_id);
                assert_eq!(addresses, vec!["127.0.0.1:5000".to_string()]);
                assert_eq!(reachable, Some(false));
            }
            other => panic!("expected initial AgentOnline event, got {other:?}"),
        }

        run_poll(&mut state, HashSet::from([peer]), 1_200, &wrapper, &cache).await;
        assert!(
            matches!(rx.try_recv(), Err(broadcast::error::TryRecvError::Empty)),
            "continuously present peer must not re-emit AgentOnline"
        );

        run_poll(&mut state, HashSet::new(), 1_350, &wrapper, &cache).await;
        assert!(
            matches!(rx.try_recv(), Err(broadcast::error::TryRecvError::Empty)),
            "peer inside grace window must not emit AgentOffline yet"
        );
        assert!(state.grace.contains(&peer));

        run_poll(&mut state, HashSet::from([peer]), 1_450, &wrapper, &cache).await;
        match rx.try_recv() {
            Ok(PresenceEvent::AgentOnline {
                agent_id: got,
                addresses,
                reachable,
            }) => {
                assert_eq!(got, agent_id);
                assert_eq!(addresses, vec!["127.0.0.1:5000".to_string()]);
                assert_eq!(reachable, Some(false));
            }
            other => panic!("expected AgentOnline wake on grace-window return, got {other:?}"),
        }
        assert!(state.present.contains(&peer));
        assert!(state.grace.is_empty());

        let adaptive_timeout = {
            let stats = wrapper.peer_stats.read().await;
            let entry = stats.get(&peer).expect("stats must be retained");
            assert_eq!(entry.last_seen(), Some(1_450));
            assert!(
                entry.inter_arrival_stats().is_some(),
                "grace return must record a second sample for adaptive timeouts"
            );
            entry.adaptive_timeout_secs(wrapper.config.adaptive_timeout_fallback_secs)
        };

        run_poll(
            &mut state,
            HashSet::new(),
            1_450 + adaptive_timeout,
            &wrapper,
            &cache,
        )
        .await;
        match rx.try_recv() {
            Ok(PresenceEvent::AgentOffline { agent_id: got }) => assert_eq!(got, agent_id),
            other => panic!("expected AgentOffline after adaptive timeout, got {other:?}"),
        }
        assert!(wrapper.peer_stats.read().await.is_empty());
    }

    #[tokio::test]
    async fn test_offline_burst_yields_so_active_subscriber_does_not_lag() {
        let config = crate::network::NetworkConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            bootstrap_nodes: Vec::new(),
            mdns_enabled: false,
            ..crate::network::NetworkConfig::default()
        };
        let network = crate::network::NetworkNode::new(config, None, None)
            .await
            .unwrap();
        let signing = saorsa_gossip_identity::MlDsaKeyPair::generate().unwrap();
        let wrapper = PresenceWrapper::new(
            signing.peer_id(),
            (signing.public_key().to_vec(), signing.secret_key().to_vec()),
            Arc::new(network),
            PresenceConfig::default(),
            None,
        )
        .unwrap();

        let burst_len = 320usize;
        let offline: Vec<PeerId> = (0..burst_len as u32).map(peer_id_from_u32).collect();
        let cache = RwLock::new(HashMap::new());
        let mut rx = wrapper.subscribe_events();

        let collector = tokio::spawn(async move {
            let mut received = 0usize;
            while received < burst_len {
                match rx.recv().await {
                    Ok(PresenceEvent::AgentOffline { .. }) => received += 1,
                    Ok(PresenceEvent::AgentOnline { .. }) => {
                        panic!("unexpected AgentOnline in offline burst");
                    }
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        panic!("active subscriber lagged by {skipped} events during offline burst");
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            received
        });

        let mut state = PresencePollState::default();
        emit_presence_poll_delta(
            &mut state,
            PresencePollDelta {
                online: Vec::new(),
                offline,
            },
            &cache,
            None,
            &wrapper.network,
            &wrapper.event_tx,
        )
        .await;

        let received = collector.await.unwrap();
        assert_eq!(received, burst_len);
    }

    async fn make_test_presence_wrapper_with_cache(
        bootstrap_cache: Option<Arc<ant_quic::BootstrapCache>>,
    ) -> PresenceWrapper {
        let config = crate::network::NetworkConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            bootstrap_nodes: Vec::new(),
            mdns_enabled: false,
            ..crate::network::NetworkConfig::default()
        };
        let network = crate::network::NetworkNode::new(config, None, None)
            .await
            .unwrap();
        let signing = saorsa_gossip_identity::MlDsaKeyPair::generate().unwrap();
        PresenceWrapper::new(
            signing.peer_id(),
            (signing.public_key().to_vec(), signing.secret_key().to_vec()),
            Arc::new(network),
            PresenceConfig::default(),
            bootstrap_cache,
        )
        .unwrap()
    }

    async fn make_test_presence_wrapper() -> PresenceWrapper {
        make_test_presence_wrapper_with_cache(None).await
    }

    async fn run_presence_poll(
        state: &mut PresencePollState,
        current: HashSet<PeerId>,
        now_secs: u64,
        wrapper: &PresenceWrapper,
        cache: &RwLock<HashMap<AgentId, DiscoveredAgent>>,
    ) {
        let delta = {
            let mut stats = wrapper.peer_stats.write().await;
            reconcile_presence_poll(
                state,
                current,
                &mut stats,
                now_secs,
                wrapper.config.adaptive_timeout_fallback_secs,
                MAX_PEER_STATS_ENTRIES,
            )
        };
        emit_presence_poll_delta(
            state,
            delta,
            cache,
            wrapper.bootstrap_cache.as_deref(),
            &wrapper.network,
            &wrapper.event_tx,
        )
        .await;
    }

    #[tokio::test]
    async fn test_delayed_offline_retains_resolved_agent_id_after_cache_eviction() {
        let wrapper = make_test_presence_wrapper().await;
        let peer = peer_id_from_u32(88);
        let fallback_id = AgentId(*peer.as_bytes());
        let agent_id = AgentId([0xAA; 32]);
        assert_ne!(agent_id, fallback_id);

        let mut cache_map = HashMap::new();
        cache_map.insert(
            agent_id,
            make_discovered_agent(agent_id, MachineId(*peer.as_bytes())),
        );
        let cache = RwLock::new(cache_map);

        let mut rx = wrapper.subscribe_events();
        let mut state = PresencePollState::default();

        run_presence_poll(&mut state, HashSet::from([peer]), 1_000, &wrapper, &cache).await;
        match rx.try_recv() {
            Ok(PresenceEvent::AgentOnline { agent_id: got, .. }) => assert_eq!(got, agent_id),
            other => panic!("expected initial AgentOnline with resolved AgentId, got {other:?}"),
        }
        assert_eq!(state.resolved_agents.get(&peer), Some(&agent_id));

        run_presence_poll(&mut state, HashSet::new(), 1_100, &wrapper, &cache).await;
        assert!(matches!(
            rx.try_recv(),
            Err(broadcast::error::TryRecvError::Empty)
        ));
        assert!(state.grace.contains(&peer));

        cache.write().await.remove(&agent_id);
        {
            let snapshot = cache.read().await;
            assert!(peer_to_agent_id(peer, &snapshot).is_none());
        }

        run_presence_poll(&mut state, HashSet::new(), 1_200, &wrapper, &cache).await;
        assert!(matches!(
            rx.try_recv(),
            Err(broadcast::error::TryRecvError::Empty)
        ));
        assert_eq!(state.resolved_agents.get(&peer), Some(&agent_id));

        run_presence_poll(&mut state, HashSet::new(), 1_300, &wrapper, &cache).await;
        match rx.try_recv() {
            Ok(PresenceEvent::AgentOffline { agent_id: got }) => {
                assert_eq!(
                    got, agent_id,
                    "delayed AgentOffline must use remembered AgentId rather than peer-bytes fallback"
                );
            }
            other => panic!("expected delayed AgentOffline event, got {other:?}"),
        }
        assert!(state.resolved_agents.is_empty());
        assert!(wrapper.peer_stats.read().await.is_empty());
    }

    async fn poll_until_unknown_machine_entry_during_grace(
        state: &mut PresencePollState,
        wrapper: &PresenceWrapper,
        peer: PeerId,
        agent_id: AgentId,
        cache: &RwLock<HashMap<AgentId, DiscoveredAgent>>,
        rx: &mut broadcast::Receiver<PresenceEvent>,
    ) {
        cache.write().await.insert(
            agent_id,
            make_discovered_agent(agent_id, MachineId(*peer.as_bytes())),
        );
        run_presence_poll(state, HashSet::from([peer]), 1_000, wrapper, cache).await;
        match rx.try_recv() {
            Ok(PresenceEvent::AgentOnline { agent_id: got, .. }) => assert_eq!(got, agent_id),
            other => panic!("expected initial AgentOnline with resolved AgentId, got {other:?}"),
        }

        cache.write().await.remove(&agent_id);
        run_presence_poll(state, HashSet::new(), 1_100, wrapper, cache).await;
        cache.write().await.insert(
            agent_id,
            make_discovered_agent(agent_id, MachineId([0; 32])),
        );
        run_presence_poll(state, HashSet::new(), 1_150, wrapper, cache).await;
        assert!(state.grace.contains(&peer));
        assert!(matches!(
            rx.try_recv(),
            Err(broadcast::error::TryRecvError::Empty)
        ));
    }

    #[tokio::test]
    async fn test_delayed_offline_retains_agent_id_when_cached_machine_is_unknown() {
        let wrapper = make_test_presence_wrapper().await;
        let peer = peer_id_from_u32(96);
        let agent_id = AgentId([0xE1; 32]);
        let cache = RwLock::new(HashMap::new());
        let mut rx = wrapper.subscribe_events();
        let mut state = PresencePollState::default();
        poll_until_unknown_machine_entry_during_grace(
            &mut state, &wrapper, peer, agent_id, &cache, &mut rx,
        )
        .await;

        run_presence_poll(&mut state, HashSet::new(), 1_300, &wrapper, &cache).await;
        match rx.try_recv() {
            Ok(PresenceEvent::AgentOffline { agent_id: got }) => assert_eq!(got, agent_id),
            other => panic!("expected delayed AgentOffline event, got {other:?}"),
        }
        assert!(matches!(
            rx.try_recv(),
            Err(broadcast::error::TryRecvError::Empty)
        ));
        assert!(state.resolved_agents.is_empty());
    }

    #[tokio::test]
    async fn test_unknown_machine_then_real_move_does_not_emit_false_offline() {
        let wrapper = make_test_presence_wrapper().await;
        let peer = peer_id_from_u32(97);
        let new_machine = peer_id_from_u32(98);
        let agent_id = AgentId([0xE2; 32]);
        let cache = RwLock::new(HashMap::new());
        let mut rx = wrapper.subscribe_events();
        let mut state = PresencePollState::default();
        poll_until_unknown_machine_entry_during_grace(
            &mut state, &wrapper, peer, agent_id, &cache, &mut rx,
        )
        .await;

        cache.write().await.insert(
            agent_id,
            make_discovered_agent(agent_id, MachineId(*new_machine.as_bytes())),
        );
        run_presence_poll(&mut state, HashSet::new(), 1_300, &wrapper, &cache).await;
        match rx.try_recv() {
            Ok(PresenceEvent::AgentOffline { agent_id: got }) => {
                assert_eq!(got, AgentId(*peer.as_bytes()));
            }
            other => panic!("expected fallback AgentOffline event, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_unknown_machine_does_not_change_returning_peer_online_id() {
        for evict_before_return in [false, true] {
            let wrapper = make_test_presence_wrapper().await;
            let peer = peer_id_from_u32(99);
            let fallback_id = AgentId(*peer.as_bytes());
            let agent_id = AgentId([0xE3; 32]);
            let cache = RwLock::new(HashMap::new());
            let mut rx = wrapper.subscribe_events();
            let mut state = PresencePollState::default();
            poll_until_unknown_machine_entry_during_grace(
                &mut state, &wrapper, peer, agent_id, &cache, &mut rx,
            )
            .await;

            if evict_before_return {
                cache.write().await.clear();
            }
            run_presence_poll(&mut state, HashSet::from([peer]), 1_200, &wrapper, &cache).await;
            match rx.try_recv() {
                Ok(PresenceEvent::AgentOnline { agent_id: got, .. }) => {
                    assert_eq!(got, fallback_id);
                }
                other => panic!("expected fallback AgentOnline event, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn test_remembered_agent_id_refreshes_on_late_resolution_and_change() {
        let wrapper = make_test_presence_wrapper().await;
        let peer = peer_id_from_u32(89);
        let fallback_id = AgentId(*peer.as_bytes());
        let agent_v1 = AgentId([0xB1; 32]);
        let agent_v2 = AgentId([0xB2; 32]);

        let cache = RwLock::new(HashMap::new());
        let mut rx = wrapper.subscribe_events();
        let mut state = PresencePollState::default();

        run_presence_poll(&mut state, HashSet::from([peer]), 1_000, &wrapper, &cache).await;
        match rx.try_recv() {
            Ok(PresenceEvent::AgentOnline { agent_id: got, .. }) => assert_eq!(got, fallback_id),
            other => panic!("expected fallback AgentOnline before discovery, got {other:?}"),
        }
        assert!(!state.resolved_agents.contains_key(&peer));

        cache.write().await.insert(
            agent_v1,
            make_discovered_agent(agent_v1, MachineId(*peer.as_bytes())),
        );
        run_presence_poll(&mut state, HashSet::from([peer]), 1_050, &wrapper, &cache).await;
        assert!(matches!(
            rx.try_recv(),
            Err(broadcast::error::TryRecvError::Empty)
        ));
        assert_eq!(state.resolved_agents.get(&peer), Some(&agent_v1));

        let mut v2_entry = make_discovered_agent(agent_v2, MachineId(*peer.as_bytes()));
        v2_entry.last_seen = 1_100;
        cache.write().await.insert(agent_v2, v2_entry);
        run_presence_poll(&mut state, HashSet::from([peer]), 1_100, &wrapper, &cache).await;
        assert!(matches!(
            rx.try_recv(),
            Err(broadcast::error::TryRecvError::Empty)
        ));
        assert_eq!(state.resolved_agents.get(&peer), Some(&agent_v2));

        run_presence_poll(&mut state, HashSet::new(), 1_200, &wrapper, &cache).await;
        assert!(matches!(
            rx.try_recv(),
            Err(broadcast::error::TryRecvError::Empty)
        ));
        cache.write().await.clear();

        run_presence_poll(&mut state, HashSet::new(), 1_400, &wrapper, &cache).await;
        match rx.try_recv() {
            Ok(PresenceEvent::AgentOffline { agent_id: got }) => {
                assert_eq!(
                    got, agent_v2,
                    "delayed AgentOffline must carry the latest resolved AgentId"
                );
            }
            other => panic!("expected delayed AgentOffline with refreshed AgentId, got {other:?}"),
        }
        assert!(state.resolved_agents.is_empty());
        assert!(wrapper.peer_stats.read().await.is_empty());
    }

    #[tokio::test]
    async fn test_agent_moved_to_another_machine_does_not_emit_false_offline() {
        let wrapper = make_test_presence_wrapper().await;
        let m1 = peer_id_from_u32(90);
        let m2 = peer_id_from_u32(91);
        let m1_fallback = AgentId(*m1.as_bytes());
        let agent_a = AgentId([0xC1; 32]);
        assert_ne!(agent_a, m1_fallback);

        let mut cache_map = HashMap::new();
        cache_map.insert(
            agent_a,
            make_discovered_agent(agent_a, MachineId(*m1.as_bytes())),
        );
        let cache = RwLock::new(cache_map);

        let mut rx = wrapper.subscribe_events();
        let mut state = PresencePollState::default();

        run_presence_poll(&mut state, HashSet::from([m1]), 1_000, &wrapper, &cache).await;
        match rx.try_recv() {
            Ok(PresenceEvent::AgentOnline { agent_id: got, .. }) => assert_eq!(got, agent_a),
            other => panic!("expected initial AgentOnline for M1, got {other:?}"),
        }
        assert_eq!(state.resolved_agents.get(&m1), Some(&agent_a));

        run_presence_poll(&mut state, HashSet::new(), 1_100, &wrapper, &cache).await;
        assert!(matches!(
            rx.try_recv(),
            Err(broadcast::error::TryRecvError::Empty)
        ));
        assert!(state.grace.contains(&m1));

        {
            let mut guard = cache.write().await;
            let entry = guard.get_mut(&agent_a).unwrap();
            entry.machine_id = MachineId(*m2.as_bytes());
            entry.last_seen = 1_150;
        }

        run_presence_poll(&mut state, HashSet::from([m2]), 1_150, &wrapper, &cache).await;
        match rx.try_recv() {
            Ok(PresenceEvent::AgentOnline { agent_id: got, .. }) => assert_eq!(got, agent_a),
            other => panic!("expected AgentOnline for M2 after move, got {other:?}"),
        }
        assert!(!state.resolved_agents.contains_key(&m1));
        assert_eq!(state.resolved_agents.get(&m2), Some(&agent_a));

        run_presence_poll(&mut state, HashSet::from([m2]), 1_300, &wrapper, &cache).await;
        match rx.try_recv() {
            Ok(PresenceEvent::AgentOffline { agent_id: got }) => {
                assert_ne!(
                    got, agent_a,
                    "expired old machine must not emit AgentOffline for an agent now on another machine"
                );
                assert_eq!(got, m1_fallback);
            }
            other => panic!("expected fallback AgentOffline for expired M1, got {other:?}"),
        }
        assert!(matches!(
            rx.try_recv(),
            Err(broadcast::error::TryRecvError::Empty)
        ));
        assert!(state.present.contains(&m2));
        assert_eq!(state.resolved_agents.get(&m2), Some(&agent_a));

        let m3 = peer_id_from_u32(92);
        let m4 = peer_id_from_u32(93);
        let m3_fallback = AgentId(*m3.as_bytes());
        let agent_b = AgentId([0xC2; 32]);
        assert_ne!(agent_b, m3_fallback);

        cache.write().await.insert(
            agent_b,
            make_discovered_agent(agent_b, MachineId(*m3.as_bytes())),
        );
        run_presence_poll(&mut state, HashSet::from([m2, m3]), 2_000, &wrapper, &cache).await;
        match rx.try_recv() {
            Ok(PresenceEvent::AgentOnline { agent_id: got, .. }) => assert_eq!(got, agent_b),
            other => panic!("expected AgentOnline for M3, got {other:?}"),
        }
        assert_eq!(state.resolved_agents.get(&m3), Some(&agent_b));

        {
            let mut guard = cache.write().await;
            let entry = guard.get_mut(&agent_b).unwrap();
            entry.machine_id = MachineId(*m4.as_bytes());
            entry.last_seen = 2_050;
        }
        run_presence_poll(
            &mut state,
            HashSet::from([m2, m3, m4]),
            2_050,
            &wrapper,
            &cache,
        )
        .await;
        match rx.try_recv() {
            Ok(PresenceEvent::AgentOnline { agent_id: got, .. }) => assert_eq!(got, agent_b),
            other => panic!("expected AgentOnline for M4 while M3 is present, got {other:?}"),
        }
        assert!(!state.resolved_agents.contains_key(&m3));
        assert_eq!(state.resolved_agents.get(&m4), Some(&agent_b));

        run_presence_poll(&mut state, HashSet::from([m2, m4]), 2_350, &wrapper, &cache).await;
        match rx.try_recv() {
            Ok(PresenceEvent::AgentOffline { agent_id: got }) => {
                assert_ne!(
                    got, agent_b,
                    "expired M3 must not emit AgentOffline for agent_b now on M4"
                );
                assert_eq!(got, m3_fallback);
            }
            other => panic!("expected fallback AgentOffline for expired M3, got {other:?}"),
        }
        assert!(matches!(
            rx.try_recv(),
            Err(broadcast::error::TryRecvError::Empty)
        ));
    }

    #[tokio::test]
    async fn test_old_machine_returning_after_agent_move_does_not_emit_agent_or_merge_new_addresses(
    ) {
        let dir = tempfile::tempdir().unwrap();
        let bc_cfg = ant_quic::BootstrapCacheConfig::builder()
            .cache_dir(dir.path().join("peers"))
            .min_peers_to_save(0)
            .persist(false)
            .build();
        let bootstrap_cache = Arc::new(ant_quic::BootstrapCache::open(bc_cfg).await.unwrap());
        let wrapper =
            make_test_presence_wrapper_with_cache(Some(Arc::clone(&bootstrap_cache))).await;

        let m1 = peer_id_from_u32(94);
        let m2 = peer_id_from_u32(95);
        let m1_fallback = AgentId(*m1.as_bytes());
        let agent_a = AgentId([0xD1; 32]);
        assert_ne!(agent_a, m1_fallback);

        let m1_addr: std::net::SocketAddr = "198.51.100.1:5000".parse().unwrap();
        let m2_addr: std::net::SocketAddr = "198.51.100.2:5002".parse().unwrap();

        let mut initial_entry = make_discovered_agent(agent_a, MachineId(*m1.as_bytes()));
        initial_entry.addresses = vec![m1_addr];
        let cache = RwLock::new(HashMap::from([(agent_a, initial_entry)]));

        let mut rx = wrapper.subscribe_events();
        let mut state = PresencePollState::default();

        run_presence_poll(&mut state, HashSet::from([m1]), 1_000, &wrapper, &cache).await;
        match rx.try_recv() {
            Ok(PresenceEvent::AgentOnline {
                agent_id: got,
                addresses,
                ..
            }) => {
                assert_eq!(got, agent_a);
                assert_eq!(addresses, vec![m1_addr.to_string()]);
            }
            other => panic!("expected initial AgentOnline for M1, got {other:?}"),
        }
        let m1_ant_id = ant_quic::PeerId(*m1.as_bytes());
        let cached_m1 = bootstrap_cache
            .get_peer(&m1_ant_id)
            .await
            .expect("initial M1 addresses must be merged into bootstrap cache");
        assert_eq!(cached_m1.addresses, vec![m1_addr]);

        run_presence_poll(&mut state, HashSet::new(), 1_100, &wrapper, &cache).await;
        assert!(matches!(
            rx.try_recv(),
            Err(broadcast::error::TryRecvError::Empty)
        ));
        assert!(state.grace.contains(&m1));

        {
            let mut guard = cache.write().await;
            let entry = guard.get_mut(&agent_a).unwrap();
            entry.machine_id = MachineId(*m2.as_bytes());
            entry.addresses = vec![m2_addr];
            entry.last_seen = 1_150;
        }

        run_presence_poll(&mut state, HashSet::from([m1]), 1_150, &wrapper, &cache).await;
        match rx.try_recv() {
            Ok(PresenceEvent::AgentOnline {
                agent_id: got,
                addresses,
                ..
            }) => {
                assert_ne!(
                    got, agent_a,
                    "returning old machine must not emit AgentOnline for an agent now on another machine"
                );
                assert_eq!(got, m1_fallback);
                assert!(
                    addresses.is_empty(),
                    "returning old machine must not emit the new machine's addresses"
                );
            }
            other => panic!("expected fallback AgentOnline for returning M1, got {other:?}"),
        }
        assert!(!state.resolved_agents.contains_key(&m1));

        let cached_m1_after = bootstrap_cache
            .get_peer(&m1_ant_id)
            .await
            .expect("M1 entry should still exist from initial observation");
        assert!(
            !cached_m1_after.addresses.contains(&m2_addr),
            "M2's addresses must not be merged into bootstrap cache under M1's peer ID"
        );
        assert_eq!(cached_m1_after.addresses, vec![m1_addr]);
    }

    #[test]
    fn test_reconcile_accumulates_adaptive_timeout_and_foaf_scores_across_returns() {
        let steady = peer_id_from_u32(10);
        let jittery = peer_id_from_u32(11);
        let mut state = PresencePollState::default();
        let mut peer_stats = HashMap::new();

        let delta = reconcile_presence_poll(
            &mut state,
            HashSet::from([steady, jittery]),
            &mut peer_stats,
            1_000,
            300,
            MAX_PEER_STATS_ENTRIES,
        );
        assert_eq!(delta.online.len(), 2);
        assert!(delta.offline.is_empty());

        let mut steady_online_events = 1usize;
        let mut jittery_online_events = 1usize;

        for step in [
            (1_010, HashSet::from([steady])),
            (1_020, HashSet::from([steady, jittery])),
            (1_030, HashSet::from([jittery])),
            (1_060, HashSet::from([steady, jittery])),
            (1_090, HashSet::from([jittery])),
            (1_100, HashSet::new()),
            (1_120, HashSet::from([steady])),
            (1_150, HashSet::new()),
            (1_180, HashSet::from([steady, jittery])),
            (1_190, HashSet::from([steady])),
            (1_200, HashSet::from([steady, jittery])),
            (1_210, HashSet::from([jittery])),
            (1_240, HashSet::from([steady, jittery])),
            (1_350, HashSet::from([steady])),
            (1_460, HashSet::from([steady, jittery])),
        ] {
            let delta = reconcile_presence_poll(
                &mut state,
                step.1,
                &mut peer_stats,
                step.0,
                300,
                MAX_PEER_STATS_ENTRIES,
            );
            steady_online_events += delta.online.iter().filter(|&&p| p == steady).count();
            jittery_online_events += delta.online.iter().filter(|&&p| p == jittery).count();
            assert!(
                delta.offline.is_empty(),
                "neither peer should go offline during grace-window returns at t={}",
                step.0
            );
        }

        assert_eq!(steady_online_events, 5);
        assert_eq!(jittery_online_events, 5);

        let (steady_mean, steady_stddev) = peer_stats[&steady]
            .inter_arrival_stats()
            .expect("steady peer must accumulate inter-arrival stats across returns");
        assert!((steady_mean - 60.0).abs() < 0.001);
        assert!(steady_stddev < 0.001);
        assert_eq!(peer_stats[&steady].adaptive_timeout_secs(300), 180);

        let (jittery_mean, jittery_stddev) = peer_stats[&jittery]
            .inter_arrival_stats()
            .expect("jittery peer must accumulate inter-arrival stats across returns");
        assert!((jittery_mean - 115.0).abs() < 0.001);
        assert!(jittery_stddev > 100.0);
        let jittery_timeout = peer_stats[&jittery].adaptive_timeout_secs(300);
        assert!(
            jittery_timeout > 300,
            "jittery peer timeout ({jittery_timeout}) must exceed 300 s fallback"
        );

        let steady_score = foaf_peer_score(&peer_stats[&steady]);
        let jittery_score = foaf_peer_score(&peer_stats[&jittery]);
        assert!(steady_score > 0.99);
        assert!(jittery_score < 0.05);
        assert!(steady_score > jittery_score);

        let delta = reconcile_presence_poll(
            &mut state,
            HashSet::new(),
            &mut peer_stats,
            1_460 + 180 - 1,
            300,
            MAX_PEER_STATS_ENTRIES,
        );
        assert!(delta.offline.is_empty());

        let delta = reconcile_presence_poll(
            &mut state,
            HashSet::new(),
            &mut peer_stats,
            1_460 + 180,
            300,
            MAX_PEER_STATS_ENTRIES,
        );
        assert_eq!(delta.offline, vec![steady]);
        assert!(!peer_stats.contains_key(&steady));
        assert!(peer_stats.contains_key(&jittery));

        let delta = reconcile_presence_poll(
            &mut state,
            HashSet::new(),
            &mut peer_stats,
            1_460 + jittery_timeout - 1,
            300,
            MAX_PEER_STATS_ENTRIES,
        );
        assert!(delta.offline.is_empty());
        assert!(peer_stats.contains_key(&jittery));

        let delta = reconcile_presence_poll(
            &mut state,
            HashSet::new(),
            &mut peer_stats,
            1_460 + jittery_timeout,
            300,
            MAX_PEER_STATS_ENTRIES,
        );
        assert_eq!(delta.offline, vec![jittery]);
        assert!(peer_stats.is_empty());
        assert!(state.present.is_empty());
        assert!(state.grace.is_empty());
    }

    #[test]
    fn test_continuously_online_peer_retains_grace_without_poll_interval_samples() {
        let peer = peer_id_from_u32(12);
        let mut state = PresencePollState::default();
        let mut peer_stats = HashMap::new();

        let delta = reconcile_presence_poll(
            &mut state,
            HashSet::from([peer]),
            &mut peer_stats,
            1_000,
            300,
            MAX_PEER_STATS_ENTRIES,
        );
        assert_eq!(delta.online, vec![peer]);

        for t in [1_010, 1_500, 2_000] {
            let delta = reconcile_presence_poll(
                &mut state,
                HashSet::from([peer]),
                &mut peer_stats,
                t,
                300,
                MAX_PEER_STATS_ENTRIES,
            );
            assert!(delta.online.is_empty());
            assert!(delta.offline.is_empty());
        }

        assert!(
            peer_stats[&peer].inter_arrival_stats().is_none(),
            "steady polls while online must not inject poll-interval samples"
        );
        assert_eq!(peer_stats[&peer].last_seen(), Some(1_000));

        let delta = reconcile_presence_poll(
            &mut state,
            HashSet::new(),
            &mut peer_stats,
            2_100,
            300,
            MAX_PEER_STATS_ENTRIES,
        );
        assert!(
            delta.offline.is_empty(),
            "peer continuously online until t=2000 must still get its grace window at t=2100"
        );
        assert!(state.grace.contains(&peer));

        let delta = reconcile_presence_poll(
            &mut state,
            HashSet::new(),
            &mut peer_stats,
            2_300,
            300,
            MAX_PEER_STATS_ENTRIES,
        );
        assert_eq!(delta.offline, vec![peer]);
        assert!(peer_stats.is_empty());
        assert!(state.grace.is_empty());
    }

    #[test]
    fn test_peer_stats_bounded_under_churn_and_drains_after_timeout() {
        let cap = 32;
        let mut state = PresencePollState::default();
        let mut peer_stats = HashMap::new();

        let wave1: HashSet<PeerId> = (0..40).map(peer_id_from_u32).collect();
        let delta =
            reconcile_presence_poll(&mut state, wave1.clone(), &mut peer_stats, 1_000, 300, cap);
        assert_eq!(delta.online.len(), 40);
        assert!(delta.offline.is_empty());
        assert_eq!(peer_stats.len(), cap);

        let wave2: HashSet<PeerId> = (100..140).map(peer_id_from_u32).collect();
        let delta =
            reconcile_presence_poll(&mut state, wave2.clone(), &mut peer_stats, 1_050, 300, cap);
        assert_eq!(delta.online.len(), 40);
        assert_eq!(
            delta.offline.iter().copied().collect::<HashSet<_>>(),
            wave1,
            "all absent wave1 peers must emit offline once cap evicts their grace entries"
        );
        assert_eq!(peer_stats.len(), cap);
        assert!(
            peer_stats.keys().all(|peer| wave2.contains(peer)),
            "absent grace-window peers must be evicted before online peers"
        );
        assert!(state.grace.is_empty());

        let delta =
            reconcile_presence_poll(&mut state, HashSet::new(), &mut peer_stats, 1_060, 300, cap);
        assert_eq!(peer_stats.len(), cap);
        assert_eq!(state.grace.len(), cap);
        assert_eq!(
            delta.offline.len(),
            wave2.len() - cap,
            "online wave2 peers evicted from peer_stats must emit offline immediately when absent"
        );
        assert!(delta.offline.iter().all(|peer| wave2.contains(peer)));

        let delta_final =
            reconcile_presence_poll(&mut state, HashSet::new(), &mut peer_stats, 1_400, 300, cap);
        assert_eq!(delta_final.offline.len(), cap);
        let all_wave2_offline: HashSet<PeerId> = delta
            .offline
            .into_iter()
            .chain(delta_final.offline)
            .collect();
        assert_eq!(all_wave2_offline, wave2);
        assert!(peer_stats.is_empty());
        assert!(state.present.is_empty());
        assert!(state.grace.is_empty());
    }

    #[test]
    fn test_peer_stats_shrinks_capacity_after_burst_drains() {
        let mut state = PresencePollState::default();
        let mut peer_stats = HashMap::new();

        let burst: HashSet<PeerId> = (0..500).map(peer_id_from_u32).collect();
        let _ = reconcile_presence_poll(
            &mut state,
            burst,
            &mut peer_stats,
            1_000,
            300,
            MAX_PEER_STATS_ENTRIES,
        );
        assert_eq!(peer_stats.len(), 500);
        let peak_capacity = peer_stats.capacity();
        assert!(peak_capacity >= 500);

        let survivors: HashSet<PeerId> = (0..10).map(peer_id_from_u32).collect();
        let delta = reconcile_presence_poll(
            &mut state,
            survivors,
            &mut peer_stats,
            1_400,
            300,
            MAX_PEER_STATS_ENTRIES,
        );
        assert_eq!(delta.offline.len(), 490);
        assert_eq!(peer_stats.len(), 10);
        assert!(
            peer_stats.capacity() < peak_capacity / 2,
            "partial drain should shrink non-empty peer_stats capacity from {peak_capacity}, got {}",
            peer_stats.capacity()
        );

        let delta = reconcile_presence_poll(
            &mut state,
            HashSet::new(),
            &mut peer_stats,
            1_800,
            300,
            MAX_PEER_STATS_ENTRIES,
        );
        assert_eq!(delta.offline.len(), 10);
        assert!(peer_stats.is_empty());
        assert!(state.present.is_empty());
        assert!(state.grace.is_empty());
        assert!(peer_stats.capacity() <= SHRINK_CAPACITY_FLOOR);
        assert!(state.present.capacity() <= SHRINK_CAPACITY_FLOOR);
        assert!(state.grace.capacity() <= SHRINK_CAPACITY_FLOOR);
    }

    // ── Phase 1.5: proptest property tests ────────────────────────────────────

    mod proptest_presence {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #![proptest_config(proptest::test_runner::Config {
                cases: 100,
                ..Default::default()
            })]

            #[test]
            fn proptest_foaf_peer_score_in_range(
                timestamps in proptest::collection::vec(0_u64..10_000_000_u64, 1..=20)
            ) {
                let mut stats = PeerBeaconStats::new();
                let mut sorted = timestamps.clone();
                sorted.sort_unstable();
                for t in sorted {
                    stats.record(t);
                }
                let score = foaf_peer_score(&stats);
                prop_assert!(
                    (0.0_f64..=1.0_f64).contains(&score),
                    "foaf_peer_score must be in [0.0, 1.0], got {score}"
                );
            }

            #[test]
            fn proptest_adaptive_timeout_clamped(
                timestamps in proptest::collection::vec(0_u64..10_000_000_u64, 2..=20)
            ) {
                let mut stats = PeerBeaconStats::new();
                let mut sorted = timestamps.clone();
                sorted.sort_unstable();
                for t in sorted {
                    stats.record(t);
                }
                let timeout = stats.adaptive_timeout_secs(300);
                prop_assert!(
                    (180..=600).contains(&timeout),
                    "adaptive_timeout_secs must be in [180, 600], got {timeout}"
                );
            }
        }
    }
}
