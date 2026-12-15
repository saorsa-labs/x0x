// Copyright 2024 Saorsa Labs Ltd.
//
// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Licensed under either of the MIT license (LICENSE-MIT) or the Apache
// License, Version 2.0 (LICENSE-APACHE), at your option.

//! Main bootstrap cache implementation.

use super::config::BootstrapCacheConfig;
use super::entry::{CachedPeer, ConnectionOutcome, PeerCapabilities, PeerSource};
use super::persistence::{CacheData, CachePersistence};
use super::selection::select_epsilon_greedy;
use crate::nat_traversal_api::PeerId;
use crate::reachability::{ReachabilityScope, socket_addr_scope};
use crate::shared::normalize_socket_addr;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Instant, SystemTime};
use tokio::sync::{Mutex, RwLock, broadcast};
use tracing::{debug, info, warn};

const MAX_ADDRESSES_PER_PEER: usize = 10;
const MAX_HINT_ADDRESSES_PER_PEER: usize = 6;

fn canonicalize_addrs(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    addrs
        .into_iter()
        .map(normalize_socket_addr)
        .filter(|a| !crate::socket_slot::is_synthetic_virtual_addr(*a))
        .collect()
}

fn dedupe_capped(addrs: Vec<SocketAddr>, max: usize) -> Vec<SocketAddr> {
    let mut out = Vec::with_capacity(addrs.len().min(max));
    for addr in addrs {
        if out.len() >= max {
            break;
        }
        if !out.contains(&addr) {
            out.push(addr);
        }
    }
    out
}

/// Merge addresses from an active connection: connected addresses go to the
/// front so the newest live address is never truncated away.
fn merge_connection_addresses(existing: &mut Vec<SocketAddr>, connected: &[SocketAddr]) {
    let mut merged = Vec::with_capacity(MAX_ADDRESSES_PER_PEER);
    for addr in connected {
        if merged.len() >= MAX_ADDRESSES_PER_PEER {
            break;
        }
        if !merged.contains(addr) {
            merged.push(*addr);
        }
    }
    for addr in existing.iter() {
        if merged.len() >= MAX_ADDRESSES_PER_PEER {
            break;
        }
        if !merged.contains(addr) {
            merged.push(*addr);
        }
    }
    *existing = merged;
}

/// Insert a single observed address at the front, truncating to the cap.
fn insert_observed_address(addresses: &mut Vec<SocketAddr>, addr: SocketAddr) {
    if let Some(pos) = addresses.iter().position(|a| *a == addr) {
        addresses.remove(pos);
    }
    addresses.insert(0, addr);
    addresses.truncate(MAX_ADDRESSES_PER_PEER);
}

/// Merge addresses from an unverified hint: never reorder existing addresses,
/// and enforce a sub-quota so hints cannot fill all slots. Returns `true` if
/// at least one new address was added.
fn merge_hint_addresses(existing: &mut Vec<SocketAddr>, hints: &[SocketAddr]) -> bool {
    let limit = MAX_HINT_ADDRESSES_PER_PEER.min(MAX_ADDRESSES_PER_PEER);
    let mut added = false;
    for addr in hints {
        if existing.len() >= limit {
            break;
        }
        if !existing.contains(addr) {
            existing.push(*addr);
            added = true;
        }
    }
    added
}

/// Bootstrap cache event for notifications
#[derive(Debug, Clone)]
pub enum CacheEvent {
    /// Cache was updated (peers added/removed/modified)
    Updated {
        /// Current peer count
        peer_count: usize,
    },
    /// Cache was saved to disk
    Saved,
    /// Cache was merged from another source
    Merged {
        /// Number of peers added from merge
        added: usize,
    },
    /// Stale peers were cleaned up
    Cleaned {
        /// Number of peers removed
        removed: usize,
    },
}

/// Cache statistics
#[derive(Debug, Clone, Default)]
pub struct CacheStats {
    /// Total number of cached peers
    pub total_peers: usize,
    /// Peers that support relay
    pub relay_peers: usize,
    /// Peers that support NAT coordination
    pub coordinator_peers: usize,
    /// Peers that support dual-stack (IPv4 + IPv6) bridging
    pub dual_stack_relay_peers: usize,
    /// Average quality score across all peers
    pub average_quality: f64,
    /// Number of untested peers
    pub untested_peers: usize,
}

/// Greedy bootstrap cache with quality-based peer selection.
///
/// This cache stores peer information with quality metrics and provides
/// epsilon-greedy selection to balance exploitation (using known-good peers)
/// with exploration (trying new peers to discover potentially better ones).
#[derive(Debug)]
pub struct BootstrapCache {
    config: BootstrapCacheConfig,
    /// The local node's own PeerId. The cache never stores or selects it
    /// (#269). `None` for a cache opened without a local identity.
    local_peer_id: Option<PeerId>,
    data: Arc<RwLock<CacheData>>,
    /// `None` when the cache is in-memory only (`config.persist == false`).
    persistence: Option<CachePersistence>,
    event_tx: broadcast::Sender<CacheEvent>,
    last_save: Arc<RwLock<Instant>>,
    last_cleanup: Arc<RwLock<Instant>>,
    /// Serialises in-process snapshot+write so concurrent `save()` calls never
    /// race on disk or write an older snapshot over a newer one.
    save_lock: Arc<Mutex<()>>,
    /// Set on any mutation; cleared after a successful `save()`.
    dirty: Arc<AtomicBool>,
}

impl BootstrapCache {
    // ... (existing open/subscribe methods)
    /// Open or create a bootstrap cache.
    ///
    /// Loads existing cache data from disk if available, otherwise starts fresh.
    /// With `config.persist == false` the cache is in-memory only: nothing is
    /// loaded, nothing is ever written, and no cache directory is created.
    ///
    /// Every address is stored in canonical form: an IPv4-mapped IPv6 address
    /// (`::ffff:a.b.c.d`) becomes plain IPv4 at load and at insert (#269).
    /// A node that knows its own PeerId should use
    /// [`Self::open_for_local_peer`] instead.
    pub async fn open(config: BootstrapCacheConfig) -> std::io::Result<Self> {
        Self::open_inner(config, None).await
    }

    /// Open or create a bootstrap cache for the node whose own PeerId is
    /// `local_peer_id`.
    ///
    /// Same as [`Self::open`], and the cache never holds the local node's own
    /// entry (#269): an entry for `local_peer_id` is dropped when an existing
    /// cache file loads, every insert path ignores it, and no selection
    /// returns it. A node can learn its own announcement from the network
    /// (for example after a restart); without this exclusion it could select
    /// itself as a relay or coordinator and dial itself.
    ///
    /// [`crate::p2p_endpoint::P2pEndpoint`] opens its cache this way.
    pub async fn open_for_local_peer(
        config: BootstrapCacheConfig,
        local_peer_id: PeerId,
    ) -> std::io::Result<Self> {
        Self::open_inner(config, Some(local_peer_id)).await
    }

    async fn open_inner(
        config: BootstrapCacheConfig,
        local_peer_id: Option<PeerId>,
    ) -> std::io::Result<Self> {
        let persistence = if config.persist {
            Some(CachePersistence::new(
                &config.cache_dir,
                config.enable_file_locking,
            )?)
        } else {
            None
        };
        let mut data = match &persistence {
            Some(p) => p.load()?,
            None => CacheData::new(super::persistence::generate_instance_id()),
        };
        // Entries from disk were written without these guards (older builds,
        // or another process): clean them here. The stored format is
        // unchanged; the next save writes the clean entries.
        if let Some(local) = local_peer_id
            && data.peers.remove(&local.0).is_some()
        {
            info!("Dropped the local node's own entry from the bootstrap cache");
        }
        for peer in data.peers.values_mut() {
            peer.normalize_addresses();
        }
        let (event_tx, _) = broadcast::channel(256);
        let now = Instant::now();

        info!(
            "Opened bootstrap cache with {} peers (persist: {})",
            data.peers.len(),
            config.persist
        );

        Ok(Self {
            config,
            local_peer_id,
            data: Arc::new(RwLock::new(data)),
            persistence,
            event_tx,
            last_save: Arc::new(RwLock::new(now)),
            last_cleanup: Arc::new(RwLock::new(now)),
            save_lock: Arc::new(Mutex::new(())),
            dirty: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Subscribe to cache events
    pub fn subscribe(&self) -> broadcast::Receiver<CacheEvent> {
        self.event_tx.subscribe()
    }

    /// Get the number of cached peers
    pub async fn peer_count(&self) -> usize {
        self.data.read().await.peers.len()
    }

    /// Get a specific peer from the cache
    pub async fn get_peer(&self, peer_id: &PeerId) -> Option<CachedPeer> {
        let mut data = self.data.write().await;
        let peer = data.peers.get_mut(&peer_id.0)?;
        peer.capabilities
            .refresh_direct_capabilities(self.config.reachability_ttl, SystemTime::now());
        peer.calculate_quality(&self.config.weights);
        Some(peer.clone())
    }

    fn refresh_cached_peer(&self, peer: &mut CachedPeer, now: SystemTime) {
        peer.capabilities
            .refresh_direct_capabilities(self.config.reachability_ttl, now);
        peer.calculate_quality(&self.config.weights);
    }

    /// Whether `peer_id` is the local node's own PeerId (#269).
    fn is_local_peer(&self, peer_id: &PeerId) -> bool {
        self.local_peer_id.as_ref() == Some(peer_id)
    }

    /// Refresh every entry's derived state and return the entries that a
    /// selection may use. The local node's own entry is never a candidate
    /// (#269); load and insert already keep it out, and this is the last
    /// guard.
    async fn selection_candidates(&self) -> Vec<CachedPeer> {
        let mut data = self.data.write().await;
        let now = SystemTime::now();
        for peer in data.peers.values_mut() {
            self.refresh_cached_peer(peer, now);
        }
        data.peers
            .values()
            .filter(|peer| !self.is_local_peer(&peer.peer_id))
            .cloned()
            .collect()
    }

    /// Select peers for bootstrap using epsilon-greedy strategy.
    ///
    /// Returns up to `count` peers, balancing exploitation of known-good peers
    /// with exploration of untested peers based on the configured epsilon.
    pub async fn select_peers(&self, count: usize) -> Vec<CachedPeer> {
        let peers = self.selection_candidates().await;

        select_epsilon_greedy(&peers, count, self.config.epsilon)
            .into_iter()
            .cloned()
            .collect()
    }

    /// Select peers that support relay functionality.
    ///
    /// Returns peers sorted by quality score, preferring observed relay capability.
    pub async fn select_relay_peers(&self, count: usize) -> Vec<CachedPeer> {
        let peers = self.selection_candidates().await;

        super::selection::select_with_capabilities(&peers, count, true, false)
            .into_iter()
            .cloned()
            .collect()
    }

    /// Select peers that support NAT coordination.
    ///
    /// Returns peers sorted by quality score, preferring observed coordination capability.
    pub async fn select_coordinators(&self, count: usize) -> Vec<CachedPeer> {
        let peers = self.selection_candidates().await;

        super::selection::select_with_capabilities(&peers, count, false, true)
            .into_iter()
            .cloned()
            .collect()
    }

    /// Select relay peers that can reach a target IP version.
    ///
    /// Returns relays sorted by quality that can bridge traffic to the target.
    /// Dual-stack relays are preferred as they can reach any target.
    ///
    /// # Arguments
    /// * `count` - Maximum number of relays to return
    /// * `target` - The target address to reach. An IPv4-mapped IPv6 target
    ///   selects the same relays as its plain IPv4 form (#269).
    /// * `prefer_dual_stack` - If true, prioritize dual-stack relays
    pub async fn select_relays_for_target(
        &self,
        count: usize,
        target: &std::net::SocketAddr,
        prefer_dual_stack: bool,
    ) -> Vec<CachedPeer> {
        use super::selection::select_relays_for_target;

        let peers = self.selection_candidates().await;

        select_relays_for_target(&peers, count, *target, prefer_dual_stack)
            .into_iter()
            .cloned()
            .collect()
    }

    /// Select relay peers that support dual-stack (IPv4 + IPv6) bridging.
    ///
    /// These peers are valuable for bridging between IPv4-only and IPv6-only networks.
    pub async fn select_dual_stack_relays(&self, count: usize) -> Vec<CachedPeer> {
        use super::selection::select_dual_stack_relays;

        let peers = self.selection_candidates().await;

        select_dual_stack_relays(&peers, count)
            .into_iter()
            .cloned()
            .collect()
    }

    /// Add or update a peer in the cache.
    ///
    /// If the cache is at capacity, evicts the lowest quality peers.
    /// Addresses are stored in canonical form (IPv4-mapped IPv6 becomes plain
    /// IPv4). An entry for the local node's own PeerId is ignored (#269).
    pub async fn upsert(&self, mut peer: CachedPeer) {
        if self.is_local_peer(&peer.peer_id) {
            debug!("Ignoring bootstrap cache entry for the local node's own PeerId");
            return;
        }
        peer.normalize_addresses();

        let mut data = self.data.write().await;

        // Evict lowest quality if at capacity
        if data.peers.len() >= self.config.max_peers && !data.peers.contains_key(&peer.peer_id.0) {
            self.evict_lowest_quality(&mut data);
        }

        data.peers.insert(peer.peer_id.0, peer);

        let count = data.peers.len();
        drop(data);
        self.mark_dirty();

        let _ = self
            .event_tx
            .send(CacheEvent::Updated { peer_count: count });
    }

    /// Add a seed peer (user-provided bootstrap node).
    pub async fn add_seed(&self, peer_id: PeerId, addresses: Vec<SocketAddr>) {
        let peer = CachedPeer::new(peer_id, addresses, PeerSource::Seed);
        self.upsert(peer).await;
    }

    /// Add or merge a peer discovered from an active connection.
    ///
    /// If the peer already exists, merges addresses (up to 10, preserving
    /// order) and refreshes `last_seen` without wiping `first_seen`, `stats`,
    /// `relay_paths`, `token`, or verified reachability evidence. Only
    /// non-empty fields from `caps` are merged — existing evidence is never
    /// erased.
    pub async fn add_from_connection(
        &self,
        peer_id: PeerId,
        addresses: Vec<SocketAddr>,
        caps: Option<PeerCapabilities>,
    ) {
        if self.is_local_peer(&peer_id) {
            debug!("Ignoring add_from_connection for the local node's own PeerId");
            return;
        }

        let canonical_addrs = dedupe_capped(canonicalize_addrs(addresses), MAX_ADDRESSES_PER_PEER);

        let mut data = self.data.write().await;
        let now = SystemTime::now();

        if let Some(existing) = data.peers.get_mut(&peer_id.0) {
            merge_connection_addresses(&mut existing.addresses, &canonical_addrs);
            existing.last_seen = now;
            if existing.source == PeerSource::Merge {
                existing.source = PeerSource::Connection;
            }

            if let Some(new_caps) = caps {
                for addr in &new_caps.external_addresses {
                    existing.capabilities.record_external_address(*addr);
                }
                existing.capabilities.protocols.extend(new_caps.protocols);
                if new_caps.nat_type.is_some() {
                    existing.capabilities.nat_type = new_caps.nat_type;
                }
                for new_entry in &new_caps.reachable_addresses {
                    if let Some(ex) = existing
                        .capabilities
                        .reachable_addresses
                        .iter_mut()
                        .find(|e| e.address == new_entry.address)
                    {
                        if new_entry.verified_at > ex.verified_at {
                            ex.verified_at = new_entry.verified_at;
                            ex.scope = new_entry.scope;
                        }
                    } else {
                        existing
                            .capabilities
                            .reachable_addresses
                            .push(new_entry.clone());
                    }
                }
                existing.capabilities.direct_reachability_scope = existing
                    .capabilities
                    .reachable_addresses
                    .iter()
                    .map(|e| e.scope)
                    .max();
                if new_caps.hinted_supports_relay {
                    existing.capabilities.hinted_supports_relay = true;
                }
                if new_caps.hinted_supports_coordination {
                    existing.capabilities.hinted_supports_coordination = true;
                }
                existing.capabilities.refresh_effective_helper_flags();
            }

            existing.normalize_addresses();
            existing.calculate_quality(&self.config.weights);
        } else {
            if data.peers.len() >= self.config.max_peers {
                self.evict_lowest_quality(&mut data);
            }
            let mut peer = CachedPeer::new(peer_id, canonical_addrs, PeerSource::Connection);
            if let Some(c) = caps {
                peer.capabilities = c;
            }
            peer.normalize_addresses();
            data.peers.insert(peer_id.0, peer);
        }

        let count = data.peers.len();
        drop(data);
        self.mark_dirty();

        let _ = self
            .event_tx
            .send(CacheEvent::Updated { peer_count: count });
    }

    /// Add an unverified address hint for a peer without altering existing
    /// stats, capabilities, `last_seen`, or token.
    pub async fn add_unverified_hint(&self, peer_id: PeerId, addresses: Vec<SocketAddr>) {
        if self.is_local_peer(&peer_id) {
            return;
        }

        // Cap and deduplicate before netgroup admission and storage so one
        // hint peer can neither exceed the sub-quota nor count against more
        // than MAX_HINT_ADDRESSES_PER_PEER netgroups.
        let canonical = dedupe_capped(
            canonicalize_addrs(addresses),
            MAX_HINT_ADDRESSES_PER_PEER.min(MAX_ADDRESSES_PER_PEER),
        );
        if canonical.is_empty() {
            return;
        }

        let mut data = self.data.write().await;

        if data.peers.contains_key(&peer_id.0) {
            let is_tried = data
                .peers
                .get(&peer_id.0)
                .is_some_and(CachedPeer::is_verified_tried);
            let admitted: Vec<SocketAddr> = if is_tried {
                canonical
            } else {
                canonical
                    .into_iter()
                    .filter(|addr| self.admit_hint_addr_for_peer(&data, &peer_id.0, *addr))
                    .collect()
            };
            if admitted.is_empty() {
                return;
            }
            let Some(existing) = data.peers.get_mut(&peer_id.0) else {
                return;
            };
            if !merge_hint_addresses(&mut existing.addresses, &admitted) {
                return;
            }
        } else {
            if !self.admit_by_netgroup(&data, &canonical) {
                return;
            }
            if data.peers.len() >= self.config.max_peers
                && !self.evict_lowest_quality_unverified(&mut data)
            {
                return;
            }
            let peer = CachedPeer::new(peer_id, canonical, PeerSource::Merge);
            data.peers.insert(peer_id.0, peer);
        }

        let count = data.peers.len();
        drop(data);
        self.mark_dirty();

        let _ = self
            .event_tx
            .send(CacheEvent::Updated { peer_count: count });
    }

    /// Record a connection attempt result.
    pub async fn record_outcome(&self, peer_id: &PeerId, outcome: ConnectionOutcome) {
        let mut data = self.data.write().await;

        if let Some(peer) = data.peers.get_mut(&peer_id.0) {
            if outcome.success {
                let replaces_capabilities = outcome.capabilities_discovered.is_some();
                peer.record_success(
                    outcome.rtt_ms.unwrap_or(100),
                    outcome.capabilities_discovered,
                );
                if replaces_capabilities {
                    peer.normalize_addresses();
                }
            } else {
                peer.record_failure();
            }

            // Recalculate quality score
            peer.calculate_quality(&self.config.weights);
            drop(data);
            self.mark_dirty();
        }
    }

    /// Record successful connection.
    pub async fn record_success(&self, peer_id: &PeerId, rtt_ms: u32) {
        self.record_outcome(
            peer_id,
            ConnectionOutcome {
                success: true,
                rtt_ms: Some(rtt_ms),
                capabilities_discovered: None,
            },
        )
        .await;
    }

    /// Record failed connection.
    pub async fn record_failure(&self, peer_id: &PeerId) {
        self.record_outcome(
            peer_id,
            ConnectionOutcome {
                success: false,
                rtt_ms: None,
                capabilities_discovered: None,
            },
        )
        .await;
    }

    /// Update peer capabilities.
    pub async fn update_capabilities(&self, peer_id: &PeerId, caps: PeerCapabilities) {
        let mut data = self.data.write().await;

        if let Some(peer) = data.peers.get_mut(&peer_id.0) {
            peer.capabilities = caps;
            peer.capabilities.normalize_addresses();
            peer.calculate_quality(&self.config.weights);
            drop(data);
            self.mark_dirty();
        }
    }

    /// Record that a peer was directly reachable from this node.
    ///
    /// This is observer-scoped evidence. A peer is considered suitable for
    /// relay/bootstrap/coordinator selection only after a direct connection to
    /// one of its addresses succeeds without coordinator or relay assistance.
    /// Record an inbound peer's source address as a redial candidate WITHOUT
    /// granting reachability-derived capabilities (x0x#398 / #262 fix 4).
    ///
    /// ant-quic uses one socket for inbound and outbound, so an inbound
    /// peer's observed source port is its listening port and is a sound
    /// redial candidate. It is NOT evidence the peer is globally reachable:
    /// a NATed desktop dialling out through a cone NAT shows a global source
    /// address that only *we* (or nobody, for symmetric NATs) can reach.
    /// Granting `supports_relay`/`supports_coordination` from inbound
    /// evidence made every desktop that ever dialled a bootstrap advertise
    /// as a relay/coordinator, poisoning helper selection for third-party
    /// hole punches.
    pub async fn observe_inbound_peer_address(&self, peer_id: PeerId, address: SocketAddr) {
        if self.is_local_peer(&peer_id) {
            debug!("Ignoring inbound observation of the local node's own PeerId");
            return;
        }
        let address = normalize_socket_addr(address);
        let mut data = self.data.write().await;
        let now = SystemTime::now();
        let peer = data
            .peers
            .entry(peer_id.0)
            .or_insert_with(|| CachedPeer::new(peer_id, vec![address], PeerSource::Connection));
        insert_observed_address(&mut peer.addresses, address);
        peer.last_seen = now;
        peer.stats.success_count = peer.stats.success_count.saturating_add(1);
        self.refresh_cached_peer(peer, now);
        let count = data.peers.len();
        drop(data);
        self.mark_dirty();
        let _ = self
            .event_tx
            .send(CacheEvent::Updated { peer_count: count });
    }

    /// Record OUTBOUND-verified direct reachability: we dialled `address` and
    /// the connection succeeded, so the peer is genuinely reachable there.
    /// This is the only path that feeds capability derivation
    /// (`supports_relay` / `supports_coordination`).
    pub async fn observe_direct_reachability(&self, peer_id: PeerId, address: SocketAddr) {
        if self.is_local_peer(&peer_id) {
            debug!("Ignoring direct reachability of the local node's own PeerId");
            return;
        }
        let address = normalize_socket_addr(address);
        let mut data = self.data.write().await;
        let now = SystemTime::now();

        let peer = data
            .peers
            .entry(peer_id.0)
            .or_insert_with(|| CachedPeer::new(peer_id, vec![address], PeerSource::Connection));

        insert_observed_address(&mut peer.addresses, address);

        peer.last_seen = now;
        peer.last_attempt = Some(now);
        peer.stats.success_count = peer.stats.success_count.saturating_add(1);
        peer.capabilities.record_direct_observation(address, now);
        self.refresh_cached_peer(peer, now);

        let count = data.peers.len();
        drop(data);
        self.mark_dirty();

        let _ = self
            .event_tx
            .send(CacheEvent::Updated { peer_count: count });
    }

    /// Get a specific peer.
    pub async fn get(&self, peer_id: &PeerId) -> Option<CachedPeer> {
        let mut data = self.data.write().await;
        let peer = data.peers.get_mut(&peer_id.0)?;
        self.refresh_cached_peer(peer, SystemTime::now());
        Some(peer.clone())
    }

    /// Update the address validation token for a peer
    pub async fn update_token(&self, peer_id: PeerId, token: Vec<u8>) {
        let mut data = self.data.write().await;
        if let Some(peer) = data.peers.get_mut(&peer_id.0) {
            peer.token = Some(token);
            drop(data);
            self.mark_dirty();
        }
    }

    /// Get all tokens from cached peers (for initializing TokenStore)
    pub async fn get_all_tokens(&self) -> std::collections::HashMap<PeerId, Vec<u8>> {
        self.data
            .read()
            .await
            .peers
            .values()
            .filter_map(|p| p.token.clone().map(|t| (p.peer_id, t)))
            .collect()
    }

    /// Check if peer exists in cache.
    pub async fn contains(&self, peer_id: &PeerId) -> bool {
        self.data.read().await.peers.contains_key(&peer_id.0)
    }

    /// Remove a peer from cache.
    pub async fn remove(&self, peer_id: &PeerId) -> Option<CachedPeer> {
        let removed = self.data.write().await.peers.remove(&peer_id.0);
        if removed.is_some() {
            self.mark_dirty();
        }
        removed
    }

    /// Save cache to disk. No-op for in-memory caches (`persist: false`).
    ///
    /// Serialises in-process saves via `save_lock`, snapshots under a short
    /// read lock, drops the read lock, and serialises + fsyncs in a blocking
    /// task so the tokio worker is never stalled by I/O.
    pub async fn save(&self) -> std::io::Result<()> {
        let Some(persistence) = &self.persistence else {
            return Ok(());
        };

        let _save_guard = self.save_lock.lock().await;

        let snapshot = {
            let data = self.data.read().await;
            if data.peers.len() < self.config.min_peers_to_save {
                debug!(
                    "Skipping save: only {} peers (min: {})",
                    data.peers.len(),
                    self.config.min_peers_to_save
                );
                return Ok(());
            }
            self.dirty.swap(false, Ordering::AcqRel);
            data.clone()
        };

        let persistence = persistence.clone();
        let dirty = Arc::clone(&self.dirty);
        let save_result = tokio::task::spawn_blocking(move || {
            let mut snapshot = snapshot;
            let res = persistence.save(&mut snapshot);
            if res.is_err() {
                // Restore inside the blocking task too so cancelling the outer
                // future mid-write cannot lose the dirty bit on I/O failure.
                dirty.store(true, Ordering::Release);
            }
            res
        })
        .await;

        let io_result = match save_result {
            Ok(inner) => inner,
            Err(join_err) => {
                self.dirty.store(true, Ordering::Release);
                Err(std::io::Error::other(join_err))
            }
        };

        if let Err(e) = io_result {
            warn!("Cache save failed, dirty flag restored: {}", e);
            return Err(e);
        }

        *self.last_save.write().await = Instant::now();
        let _ = self.event_tx.send(CacheEvent::Saved);

        Ok(())
    }

    /// Cleanup stale peers.
    ///
    /// Removes peers that haven't been seen within the stale threshold.
    /// Returns the number of peers removed.
    pub async fn cleanup_stale(&self) -> usize {
        let mut data = self.data.write().await;
        let initial_count = data.peers.len();

        data.peers
            .retain(|_, peer| !peer.is_stale(self.config.stale_threshold));

        let removed = initial_count - data.peers.len();

        if removed > 0 {
            info!("Cleaned up {} stale peers", removed);
            drop(data);
            self.mark_dirty();
            let _ = self.event_tx.send(CacheEvent::Cleaned { removed });
        } else {
            drop(data);
        }

        *self.last_cleanup.write().await = Instant::now();

        removed
    }

    /// Recalculate quality scores for all peers.
    pub async fn recalculate_quality(&self) {
        let mut data = self.data.write().await;

        for peer in data.peers.values_mut() {
            peer.calculate_quality(&self.config.weights);
        }

        let count = data.peers.len();
        let _ = self
            .event_tx
            .send(CacheEvent::Updated { peer_count: count });
    }

    /// Get cache statistics.
    pub async fn stats(&self) -> CacheStats {
        let mut data = self.data.write().await;
        let now = SystemTime::now();
        for peer in data.peers.values_mut() {
            self.refresh_cached_peer(peer, now);
        }

        let relay_count = data
            .peers
            .values()
            .filter(|p| p.capabilities.supports_relay)
            .count();
        let coord_count = data
            .peers
            .values()
            .filter(|p| p.capabilities.supports_coordination)
            .count();
        let dual_stack_count = data
            .peers
            .values()
            .filter(|p| p.capabilities.supports_relay && p.capabilities.supports_dual_stack())
            .count();
        let untested = data
            .peers
            .values()
            .filter(|p| p.stats.success_count + p.stats.failure_count == 0)
            .count();
        let avg_quality = if data.peers.is_empty() {
            0.0
        } else {
            data.peers.values().map(|p| p.quality_score).sum::<f64>() / data.peers.len() as f64
        };

        CacheStats {
            total_peers: data.peers.len(),
            relay_peers: relay_count,
            coordinator_peers: coord_count,
            dual_stack_relay_peers: dual_stack_count,
            average_quality: avg_quality,
            untested_peers: untested,
        }
    }

    /// Start background maintenance tasks.
    ///
    /// Spawns a task that periodically:
    /// - Saves the cache to disk (no-op for in-memory caches)
    /// - Cleans up stale peers
    /// - Recalculates quality scores
    ///
    /// Returns a handle that can be used to cancel the task.
    ///
    /// Note: [`crate::p2p_endpoint::P2pEndpoint`] starts maintenance
    /// automatically for its own cache — embedders sharing the endpoint's
    /// cache (via [`crate::Node::bootstrap_cache`]) must not call this again.
    pub fn start_maintenance(self: Arc<Self>) -> tokio::task::JoinHandle<()> {
        let cache = self;

        tokio::spawn(async move {
            let mut save_interval = tokio::time::interval(cache.config.save_interval);
            let mut cleanup_interval = tokio::time::interval(cache.config.cleanup_interval);
            let mut quality_interval = tokio::time::interval(cache.config.quality_update_interval);
            let mut flush_interval = tokio::time::interval(std::time::Duration::from_secs(15));
            // Skip the immediate first tick on the debounced flush so we don't
            // persist an unchanged cache immediately after startup.
            flush_interval.tick().await;

            loop {
                tokio::select! {
                    _ = save_interval.tick() => {
                        if let Err(e) = cache.save().await {
                            warn!("Failed to save cache: {}", e);
                        }
                    }
                    _ = cleanup_interval.tick() => {
                        cache.cleanup_stale().await;
                    }
                    _ = quality_interval.tick() => {
                        cache.recalculate_quality().await;
                    }
                    _ = flush_interval.tick() => {
                        if cache.dirty.load(Ordering::Acquire) {
                            if let Err(e) = cache.save().await {
                                warn!("Debounced flush failed: {}", e);
                            }
                        }
                    }
                }
            }
        })
    }

    /// Get all cached peers (for export/debug, and the endpoint's dial
    /// directory). Never includes the local node's own entry (#269).
    pub async fn all_peers(&self) -> Vec<CachedPeer> {
        self.selection_candidates().await
    }

    /// Get the configuration.
    pub fn config(&self) -> &BootstrapCacheConfig {
        &self.config
    }

    fn evict_lowest_quality(&self, data: &mut CacheData) {
        let evict_count = (self.config.max_peers / 20).max(1);

        let mut sorted: Vec<_> = data.peers.iter().collect();
        sorted.sort_by(|a, b| {
            a.1.quality_score
                .partial_cmp(&b.1.quality_score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });

        let to_remove: Vec<[u8; 32]> = sorted
            .into_iter()
            .take(evict_count)
            .map(|(id, _)| *id)
            .collect();

        for id in to_remove {
            data.peers.remove(&id);
        }

        debug!("Evicted {} lowest quality peers", evict_count);
    }

    /// Evict only unverified (non-Tried) peers. Returns `true` if at least
    /// one peer was evicted.
    fn evict_lowest_quality_unverified(&self, data: &mut CacheData) -> bool {
        let mut unverified: Vec<_> = data
            .peers
            .iter()
            .filter(|(_, p)| !p.is_verified_tried())
            .collect();
        if unverified.is_empty() {
            return false;
        }
        unverified.sort_by(|a, b| {
            a.1.quality_score
                .partial_cmp(&b.1.quality_score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        let evict_count = (self.config.max_peers / 20).max(1).min(unverified.len());
        let to_remove: Vec<[u8; 32]> = unverified
            .into_iter()
            .take(evict_count)
            .map(|(id, _)| *id)
            .collect();
        for id in to_remove {
            data.peers.remove(&id);
        }
        debug!("Evicted {} lowest quality unverified peers", evict_count);
        true
    }

    fn mark_dirty(&self) {
        self.dirty.store(true, Ordering::Release);
    }

    /// Whether the netgroup cap allows merging a single hint `addr` onto an
    /// existing non-Tried peer `peer_id`. Non-global addresses are exempt; a
    /// global address is admitted when the number of *other* unverified peers
    /// holding that netgroup is below `max_peers_per_netgroup`.
    fn admit_hint_addr_for_peer(
        &self,
        data: &CacheData,
        peer_id: &[u8; 32],
        addr: SocketAddr,
    ) -> bool {
        let cap = self.config.max_peers_per_netgroup;
        if cap == 0 {
            return true;
        }
        let Some(key) = super::selection::netgroup_key(addr) else {
            return true;
        };
        let other_count = data
            .peers
            .iter()
            .filter(|(id, p)| {
                *id != peer_id
                    && !p.is_verified_tried()
                    && p.addresses
                        .iter()
                        .any(|a| super::selection::netgroup_key(*a) == Some(key))
            })
            .count();
        other_count < cap
    }

    /// Whether the netgroup cap allows inserting a new peer whose only
    /// addresses are in `addrs`. Returns `true` only when ALL addresses are
    /// non-global (exempt), or every global address's netgroup is below the
    /// configured cap.
    fn admit_by_netgroup(&self, data: &CacheData, addrs: &[SocketAddr]) -> bool {
        let cap = self.config.max_peers_per_netgroup;
        if cap == 0 {
            return true;
        }
        let global_keys: Vec<_> = addrs
            .iter()
            .filter_map(|a| super::selection::netgroup_key(*a))
            .collect();
        if global_keys.is_empty() {
            return true; // ALL addresses are non-global → exempt
        }
        for key in &global_keys {
            let count = data
                .peers
                .values()
                .filter(|p| {
                    !p.is_verified_tried()
                        && p.addresses
                            .iter()
                            .any(|a| super::selection::netgroup_key(*a).as_ref() == Some(key))
                })
                .count();
            if count >= cap {
                return false;
            }
        }
        true
    }

    /// Select a random unverified peer with at least one globally routable
    /// address, suitable for a feeler connection that may promote it from
    /// `New` → `Tried`. Skips peers that failed recently (30 min cooldown).
    pub async fn select_feeler_candidate(&self) -> Option<CachedPeer> {
        use rand::seq::SliceRandom;
        const FEELER_RETRY_COOLDOWN: std::time::Duration = std::time::Duration::from_secs(30 * 60);

        let mut data = self.data.write().await;
        let now = SystemTime::now();

        for peer in data.peers.values_mut() {
            self.refresh_cached_peer(peer, now);
        }

        let candidates: Vec<&CachedPeer> = data
            .peers
            .values()
            .filter(|p| {
                let recently_failed = p.stats.failure_count > 0
                    && p.last_attempt
                        .and_then(|t| now.duration_since(t).ok())
                        .is_some_and(|age| age < FEELER_RETRY_COOLDOWN);
                !p.is_verified_tried()
                    && !self.is_local_peer(&p.peer_id)
                    && p.addresses
                        .iter()
                        .any(|a| socket_addr_scope(*a) == Some(ReachabilityScope::Global))
                    && !recently_failed
            })
            .collect();
        candidates.choose(&mut rand::thread_rng()).cloned().cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    async fn create_test_cache(temp_dir: &TempDir) -> BootstrapCache {
        let config = BootstrapCacheConfig::builder()
            .cache_dir(temp_dir.path())
            .max_peers(100)
            .epsilon(0.0) // Pure exploitation for predictable tests
            .min_peers_to_save(1)
            .build();

        BootstrapCache::open(config).await.unwrap()
    }

    /// `persist: false` must make the cache purely in-memory: opening in a
    /// directory that does not exist succeeds, and adding peers + saving
    /// never creates the directory, cache file, or lock file. This is what
    /// lets multiple node instances on one host opt out of the shared
    /// default cache dir without cross-instance pollution.
    #[tokio::test]
    async fn in_memory_cache_never_touches_disk() {
        let temp_dir = TempDir::new().unwrap();
        let cache_dir = temp_dir.path().join("does-not-exist");
        let config = BootstrapCacheConfig::builder()
            .cache_dir(&cache_dir)
            .min_peers_to_save(1)
            .persist(false)
            .build();

        let cache = BootstrapCache::open(config).await.unwrap();
        cache
            .add_seed(PeerId([7u8; 32]), vec!["127.0.0.1:9000".parse().unwrap()])
            .await;
        cache.save().await.unwrap();

        assert!(
            !cache_dir.exists(),
            "in-memory cache must not create its cache directory"
        );
        // Runtime behaviour is unchanged: the peer is still selectable.
        assert_eq!(cache.peer_count().await, 1);
    }

    #[tokio::test]
    async fn test_cache_creation() {
        let temp_dir = TempDir::new().unwrap();
        let cache = create_test_cache(&temp_dir).await;
        assert_eq!(cache.peer_count().await, 0);
    }

    #[tokio::test]
    async fn test_add_and_get() {
        let temp_dir = TempDir::new().unwrap();
        let cache = create_test_cache(&temp_dir).await;

        let peer_id = PeerId([1u8; 32]);
        cache
            .add_seed(peer_id, vec!["127.0.0.1:9000".parse().unwrap()])
            .await;

        assert_eq!(cache.peer_count().await, 1);
        assert!(cache.contains(&peer_id).await);

        let peer = cache.get(&peer_id).await.unwrap();
        assert_eq!(peer.addresses.len(), 1);
    }

    #[tokio::test]
    async fn test_select_peers() {
        let temp_dir = TempDir::new().unwrap();
        let cache = create_test_cache(&temp_dir).await;

        // Add peers with different quality
        for i in 0..10usize {
            let peer_id = PeerId([i as u8; 32]);
            let mut peer = CachedPeer::new(
                peer_id,
                vec![format!("127.0.0.1:{}", 9000 + i).parse().unwrap()],
                PeerSource::Seed,
            );
            peer.quality_score = i as f64 / 10.0;
            cache.upsert(peer).await;
        }

        // Select should return highest quality first (epsilon=0)
        let selected = cache.select_peers(5).await;
        assert_eq!(selected.len(), 5);
        assert!(selected[0].quality_score >= selected[4].quality_score);
    }

    #[tokio::test]
    async fn test_persistence() {
        let temp_dir = TempDir::new().unwrap();

        // Create and populate cache
        {
            let cache = create_test_cache(&temp_dir).await;
            cache
                .add_seed(PeerId([1; 32]), vec!["127.0.0.1:9000".parse().unwrap()])
                .await;
            cache.save().await.unwrap();
        }

        // Reopen and verify
        {
            let cache = create_test_cache(&temp_dir).await;
            assert_eq!(cache.peer_count().await, 1);
            assert!(cache.contains(&PeerId([1; 32])).await);
        }
    }

    #[tokio::test]
    async fn test_persisted_explicit_assist_hints_survive_reopen() {
        let temp_dir = TempDir::new().unwrap();
        let peer_id = PeerId([9; 32]);
        let peer_addr: SocketAddr = "198.51.100.9:9000".parse().unwrap();

        {
            let cache = create_test_cache(&temp_dir).await;
            let mut peer = CachedPeer::new(peer_id, vec![peer_addr], PeerSource::Merge);
            peer.capabilities.record_assist_hints(true, true);
            cache.upsert(peer).await;
            cache.save().await.unwrap();
        }

        {
            let cache = create_test_cache(&temp_dir).await;
            let peer = cache.get(&peer_id).await.expect("peer should reload");
            assert!(peer.capabilities.hinted_supports_relay);
            assert!(peer.capabilities.hinted_supports_coordination);
            assert!(peer.capabilities.supports_relay);
            assert!(peer.capabilities.supports_coordination);
            assert!(peer.addresses.contains(&peer_addr));
        }
    }

    #[tokio::test]
    async fn test_quality_scoring() {
        let temp_dir = TempDir::new().unwrap();
        let cache = create_test_cache(&temp_dir).await;

        let peer_id = PeerId([1; 32]);
        cache
            .add_seed(peer_id, vec!["127.0.0.1:9000".parse().unwrap()])
            .await;

        // Initial quality should be neutral
        let peer = cache.get(&peer_id).await.unwrap();
        let initial_quality = peer.quality_score;

        // Record successes - quality should improve
        for _ in 0..5 {
            cache.record_success(&peer_id, 50).await;
        }

        let peer = cache.get(&peer_id).await.unwrap();
        assert!(peer.quality_score > initial_quality);
        assert!(peer.success_rate() > 0.9);
    }

    #[tokio::test]
    async fn test_eviction() {
        let temp_dir = TempDir::new().unwrap();
        let config = BootstrapCacheConfig::builder()
            .cache_dir(temp_dir.path())
            .max_peers(10)
            .build();

        let cache = BootstrapCache::open(config).await.unwrap();

        // Add 15 peers
        for i in 0..15u8 {
            let peer_id = PeerId([i; 32]);
            let mut peer = CachedPeer::new(
                peer_id,
                vec![format!("127.0.0.1:{}", 9000 + i as u16).parse().unwrap()],
                PeerSource::Seed,
            );
            peer.quality_score = i as f64 / 15.0;
            cache.upsert(peer).await;
        }

        // Should have evicted some
        assert!(cache.peer_count().await <= 10);
    }

    #[tokio::test]
    async fn test_stats() {
        let temp_dir = TempDir::new().unwrap();
        let cache = create_test_cache(&temp_dir).await;

        // Add some peers with capabilities
        let mut peer1 = CachedPeer::new(
            PeerId([1; 32]),
            vec!["203.0.113.1:9001".parse().unwrap()],
            PeerSource::Seed,
        );
        peer1
            .capabilities
            .record_direct_observation("203.0.113.1:9001".parse().unwrap(), SystemTime::now());
        cache.upsert(peer1).await;

        let mut peer2 = CachedPeer::new(
            PeerId([2; 32]),
            vec!["198.51.100.2:9002".parse().unwrap()],
            PeerSource::Seed,
        );
        peer2
            .capabilities
            .record_direct_observation("198.51.100.2:9002".parse().unwrap(), SystemTime::now());
        cache.upsert(peer2).await;

        cache
            .add_seed(PeerId([3; 32]), vec!["127.0.0.1:9003".parse().unwrap()])
            .await;

        let stats = cache.stats().await;
        assert_eq!(stats.total_peers, 3);
        assert_eq!(stats.relay_peers, 2);
        assert_eq!(stats.coordinator_peers, 2);
        assert_eq!(stats.untested_peers, 3);
    }

    #[tokio::test]
    async fn test_select_relay_peers() {
        let temp_dir = TempDir::new().unwrap();
        let cache = create_test_cache(&temp_dir).await;

        // Add mix of relay and non-relay peers
        for i in 0..10u8 {
            let addr: SocketAddr = format!("127.0.0.1:{}", 9000 + i as u16).parse().unwrap();
            let mut peer = CachedPeer::new(PeerId([i; 32]), vec![addr], PeerSource::Seed);
            if i % 2 == 0 {
                peer.capabilities
                    .record_direct_observation(addr, SystemTime::now());
            }
            peer.quality_score = i as f64 / 10.0;
            cache.upsert(peer).await;
        }

        // v0.13.0+: Measure, don't trust - returns all peers but prefers
        // those with observed relay capability.
        let relays = cache.select_relay_peers(10).await;
        assert_eq!(relays.len(), 10); // All peers are candidates

        // First 5 should have direct reachability evidence (prioritized)
        let relay_capable = relays
            .iter()
            .take(5)
            .filter(|p| p.capabilities.direct_reachability_scope.is_some())
            .count();
        assert_eq!(
            relay_capable, 5,
            "Scoped direct-evidence peers should be first"
        );
    }

    #[tokio::test]
    async fn test_observe_direct_reachability_preserves_local_scope_without_global_promotion() {
        let temp_dir = TempDir::new().unwrap();
        let cache = create_test_cache(&temp_dir).await;
        let peer_id = PeerId([9; 32]);
        let addr: SocketAddr = "192.168.1.50:9000".parse().unwrap();

        cache.observe_direct_reachability(peer_id, addr).await;

        let peer = cache.get(&peer_id).await.expect("peer inserted");
        assert!(!peer.capabilities.supports_relay);
        assert!(!peer.capabilities.supports_coordination);
        assert_eq!(
            peer.capabilities.direct_reachability_scope,
            Some(crate::reachability::ReachabilityScope::LocalNetwork)
        );
        assert!(peer.addresses.contains(&addr));
        assert!(
            peer.capabilities
                .reachable_addresses
                .iter()
                .any(|entry| entry.address == addr)
        );
        assert!(peer.success_rate() > 0.0);
    }
    /// #262 fix 4: an INBOUND peer's source address is a redial candidate but
    /// must not grant relay/coordinator capability — a NATed desktop dialling
    /// out shows a global source addr that is not proof of reachability.
    #[tokio::test]
    async fn inbound_observation_caches_address_without_capability_grant() {
        let temp_dir = TempDir::new().expect("tempdir");
        let cache = create_test_cache(&temp_dir).await;
        let peer_id = PeerId([41u8; 32]);
        let addr: SocketAddr = "203.0.113.9:41000".parse().expect("addr");
        cache.observe_inbound_peer_address(peer_id, addr).await;
        let peer = cache.get(&peer_id).await.expect("cached");
        assert!(peer.addresses.contains(&addr), "redial candidate kept");
        assert!(
            !peer.capabilities.supports_relay && !peer.capabilities.supports_coordination,
            "inbound evidence must not grant helper capabilities"
        );
    }

    // ========================================================================
    // #269: own-peer exclusion and IPv4-mapped address normalisation
    // ========================================================================

    const LOCAL: PeerId = PeerId([0x69; 32]);
    const OTHER: PeerId = PeerId([0x70; 32]);

    fn addr(s: &str) -> SocketAddr {
        s.parse().expect("socket addr")
    }

    fn test_config(temp_dir: &TempDir) -> BootstrapCacheConfig {
        BootstrapCacheConfig::builder()
            .cache_dir(temp_dir.path())
            .max_peers(100)
            .epsilon(0.0)
            .min_peers_to_save(1)
            .build()
    }

    /// A peer with fresh global direct evidence: the best relay candidate.
    fn relay_capable_peer(peer_id: PeerId, address: SocketAddr) -> CachedPeer {
        let mut peer = CachedPeer::new(peer_id, vec![address], PeerSource::Connection);
        peer.capabilities
            .record_direct_observation(address, SystemTime::now());
        peer.quality_score = 1.0;
        peer
    }

    /// Write `peers` with the on-disk format and no cache-layer guards, as an
    /// older build (or another process) would have written them.
    fn write_cache_file(temp_dir: &TempDir, peers: Vec<CachedPeer>) {
        let persistence = CachePersistence::new(temp_dir.path(), true).expect("persistence");
        let mut data = CacheData::new(super::super::persistence::generate_instance_id());
        for peer in peers {
            data.peers.insert(peer.peer_id.0, peer);
        }
        persistence.save(&mut data).expect("write cache file");
    }

    async fn assert_no_selection_returns(cache: &BootstrapCache, peer_id: PeerId) {
        let target = addr("203.0.113.200:9000");
        let selections = [
            ("select_peers", cache.select_peers(10).await),
            ("select_relay_peers", cache.select_relay_peers(10).await),
            ("select_coordinators", cache.select_coordinators(10).await),
            (
                "select_relays_for_target",
                cache.select_relays_for_target(10, &target, false).await,
            ),
            (
                "select_dual_stack_relays",
                cache.select_dual_stack_relays(10).await,
            ),
            ("all_peers", cache.all_peers().await),
        ];
        for (name, peers) in selections {
            assert!(
                peers.iter().all(|peer| peer.peer_id != peer_id),
                "{name} returned the local node's own entry"
            );
        }
    }

    /// #269: a restarted node must not load its own entry from a cache file
    /// that an older build wrote, and no selection may return it.
    #[tokio::test]
    async fn local_peer_entry_is_dropped_when_an_existing_file_loads() {
        let temp_dir = TempDir::new().expect("tempdir");
        write_cache_file(
            &temp_dir,
            vec![
                relay_capable_peer(LOCAL, addr("203.0.113.69:9000")),
                relay_capable_peer(OTHER, addr("203.0.113.70:9000")),
            ],
        );

        let cache = BootstrapCache::open_for_local_peer(test_config(&temp_dir), LOCAL)
            .await
            .expect("open existing cache file");

        assert!(
            !cache.contains(&LOCAL).await,
            "the local node's own entry must not load"
        );
        assert!(cache.contains(&OTHER).await, "other entries still load");
        assert_eq!(cache.peer_count().await, 1);
        assert_no_selection_returns(&cache, LOCAL).await;
    }

    /// #269: no insert path may store the local node's own entry, so no
    /// selection can return it.
    #[tokio::test]
    async fn local_peer_is_never_stored_or_selected() {
        let temp_dir = TempDir::new().expect("tempdir");
        let cache = BootstrapCache::open_for_local_peer(test_config(&temp_dir), LOCAL)
            .await
            .expect("open");
        let own_addr = addr("203.0.113.69:9000");

        cache.upsert(relay_capable_peer(LOCAL, own_addr)).await;
        cache.add_seed(LOCAL, vec![own_addr]).await;
        cache.add_from_connection(LOCAL, vec![own_addr], None).await;
        cache.observe_direct_reachability(LOCAL, own_addr).await;
        cache.observe_inbound_peer_address(LOCAL, own_addr).await;
        cache
            .upsert(relay_capable_peer(OTHER, addr("203.0.113.70:9000")))
            .await;

        assert!(
            !cache.contains(&LOCAL).await,
            "the local node's own entry must never be stored"
        );
        assert!(cache.get(&LOCAL).await.is_none());
        assert_eq!(cache.peer_count().await, 1);
        assert_no_selection_returns(&cache, LOCAL).await;
    }

    /// #269: IPv4-mapped IPv6 addresses are stored as plain IPv4, and the
    /// duplicates that the rewrite exposes are removed.
    #[tokio::test]
    async fn ipv4_mapped_addresses_are_normalised_and_deduplicated() {
        let temp_dir = TempDir::new().expect("tempdir");
        let cache = create_test_cache(&temp_dir).await;
        let mut peer = CachedPeer::new(
            OTHER,
            vec![
                addr("[::ffff:198.51.100.7]:9000"),
                addr("198.51.100.7:9000"),
                addr("[::ffff:198.51.100.8]:9001"),
                addr("[2001:db8::7]:9000"),
            ],
            PeerSource::Connection,
        );
        peer.capabilities
            .record_external_address(addr("[::ffff:198.51.100.9]:9002"));
        cache.upsert(peer).await;
        cache
            .observe_inbound_peer_address(OTHER, addr("[::ffff:198.51.100.8]:9001"))
            .await;

        let stored = cache.get(&OTHER).await.expect("peer stored");
        assert_eq!(
            stored.addresses,
            vec![
                addr("198.51.100.8:9001"),
                addr("198.51.100.7:9000"),
                addr("[2001:db8::7]:9000"),
            ],
            "mapped addresses must be stored as IPv4 without duplicates; \
             inbound observation moves to front"
        );
        assert_eq!(
            stored.capabilities.external_addresses,
            vec![addr("198.51.100.9:9002")]
        );
        assert!(
            stored
                .preferred_addresses()
                .iter()
                .all(|a| crate::shared::normalize_socket_addr(*a) == *a),
            "the dial path must never get a mapped address: {:?}",
            stored.preferred_addresses()
        );
    }

    /// #269: a mapped private (LAN) address is LAN evidence, not global
    /// evidence. Before the fix the mapped form was classified as a global
    /// IPv6 address, which granted relay and coordinator capability.
    #[tokio::test]
    async fn mapped_private_address_does_not_grant_relay_capability() {
        let temp_dir = TempDir::new().expect("tempdir");
        let cache = create_test_cache(&temp_dir).await;

        cache
            .observe_direct_reachability(OTHER, addr("[::ffff:192.168.1.50]:9000"))
            .await;

        let peer = cache.get(&OTHER).await.expect("peer stored");
        assert_eq!(peer.addresses, vec![addr("192.168.1.50:9000")]);
        assert_eq!(
            peer.capabilities
                .reachable_addresses
                .iter()
                .map(|record| (record.address, record.scope))
                .collect::<Vec<_>>(),
            vec![(
                addr("192.168.1.50:9000"),
                crate::reachability::ReachabilityScope::LocalNetwork
            )]
        );
        assert!(
            !peer.capabilities.supports_relay && !peer.capabilities.supports_coordination,
            "LAN evidence must not grant helper capability"
        );
    }

    /// #269: a cache file that an older build wrote with mapped addresses
    /// (and the wrong global scope) still loads, and loads normalised. The
    /// stored format does not change.
    #[tokio::test]
    async fn existing_cache_file_with_mapped_addresses_loads_normalised() {
        let temp_dir = TempDir::new().expect("tempdir");
        let mapped_lan = addr("[::ffff:192.168.1.60]:9000");
        let mut legacy = CachedPeer::new(
            OTHER,
            vec![mapped_lan, addr("192.168.1.60:9000")],
            PeerSource::Connection,
        );
        // What an older build recorded for a mapped LAN address.
        legacy
            .capabilities
            .reachable_addresses
            .push(super::super::entry::ReachableAddressRecord {
                address: mapped_lan,
                scope: crate::reachability::ReachabilityScope::Global,
                verified_at: SystemTime::now(),
            });
        legacy.capabilities.direct_reachability_scope =
            Some(crate::reachability::ReachabilityScope::Global);
        legacy.capabilities.supports_relay = true;
        legacy.capabilities.supports_coordination = true;
        write_cache_file(&temp_dir, vec![legacy]);

        let cache = BootstrapCache::open(test_config(&temp_dir))
            .await
            .expect("an existing cache file must still load");
        let peer = cache.get(&OTHER).await.expect("peer loaded");

        assert_eq!(peer.addresses, vec![addr("192.168.1.60:9000")]);
        assert_eq!(
            peer.capabilities
                .reachable_addresses
                .iter()
                .map(|record| (record.address, record.scope))
                .collect::<Vec<_>>(),
            vec![(
                addr("192.168.1.60:9000"),
                crate::reachability::ReachabilityScope::LocalNetwork
            )]
        );
        assert!(
            !peer.capabilities.supports_relay,
            "reloaded LAN evidence must not keep a relay grant"
        );
        let relays = cache
            .select_relays_for_target(1, &addr("192.168.1.99:9000"), false)
            .await;
        assert!(
            relays
                .iter()
                .flat_map(CachedPeer::preferred_addresses)
                .all(|a| a.is_ipv4()),
            "relay selection must hand out IPv4, not mapped IPv6"
        );
    }

    /// #269 round 2: relays are stored as IPv4 after normalisation, so a
    /// target in IPv4-mapped form must select the same relays as the same
    /// target in plain IPv4 form. Before the fix the mapped target was an
    /// IPv6 target to the family filter, which removed every IPv4 relay.
    #[tokio::test]
    async fn mapped_target_selects_the_same_relays_as_plain_ipv4_target() {
        let temp_dir = TempDir::new().expect("tempdir");
        let cache = create_test_cache(&temp_dir).await;
        let lan_relay = PeerId([0x71; 32]);
        cache
            .observe_direct_reachability(OTHER, addr("[::ffff:127.0.0.1]:9001"))
            .await;
        cache
            .observe_direct_reachability(lan_relay, addr("[::ffff:192.168.1.20]:9003"))
            .await;

        for (mapped, plain) in [
            ("[::ffff:127.0.0.2]:9002", "127.0.0.2:9002"),
            ("[::ffff:192.168.1.30]:9002", "192.168.1.30:9002"),
            ("[::ffff:203.0.113.5]:9002", "203.0.113.5:9002"),
        ] {
            let ids = |peers: Vec<CachedPeer>| -> Vec<PeerId> {
                peers.into_iter().map(|peer| peer.peer_id).collect()
            };
            let for_mapped = ids(cache
                .select_relays_for_target(4, &addr(mapped), false)
                .await);
            let for_plain = ids(cache.select_relays_for_target(4, &addr(plain), false).await);
            assert!(!for_plain.is_empty(), "{plain} must select a relay");
            assert_eq!(
                for_mapped, for_plain,
                "{mapped} must select the same relays as {plain}"
            );
        }
    }

    /// #269 round 2: the bridge check compares address families, so a mapped
    /// source or target must count as IPv4.
    #[test]
    fn can_bridge_treats_mapped_addresses_as_ipv4() {
        let mut caps = PeerCapabilities::default();
        caps.record_external_address(addr("198.51.100.20:9000"));
        let v4 = addr("198.51.100.1:9000");
        let mapped = addr("[::ffff:198.51.100.2]:9000");
        assert!(
            caps.can_bridge(&v4, &mapped) && caps.can_bridge(&mapped, &v4),
            "an IPv4-only relay can bridge IPv4 to IPv4-mapped traffic"
        );
        assert!(
            !caps.can_bridge(&v4, &addr("[2001:db8::2]:9000")),
            "an IPv4-only relay still cannot bridge to native IPv6"
        );
    }

    /// #262 fix 4 counterpart: OUTBOUND-verified reachability still grants.
    #[tokio::test]
    async fn outbound_observation_still_grants_capability() {
        let temp_dir = TempDir::new().expect("tempdir");
        let cache = create_test_cache(&temp_dir).await;
        let peer_id = PeerId([42u8; 32]);
        let addr: SocketAddr = "203.0.113.10:41001".parse().expect("addr");
        cache.observe_direct_reachability(peer_id, addr).await;
        let peer = cache.get(&peer_id).await.expect("cached");
        assert!(
            peer.capabilities.supports_relay && peer.capabilities.supports_coordination,
            "outbound global evidence grants helper capabilities"
        );
    }

    // ========================================================================
    // Deliverable 4A: non-destructive merge in add_from_connection
    // ========================================================================

    #[tokio::test]
    async fn add_from_connection_merges_addresses_preserving_existing() {
        let temp_dir = TempDir::new().expect("tempdir");
        let cache = create_test_cache(&temp_dir).await;
        let peer_id = PeerId([50; 32]);
        let a1 = addr("203.0.113.1:9000");
        let a2 = addr("203.0.113.2:9001");
        let a3 = addr("203.0.113.3:9002");

        cache.add_from_connection(peer_id, vec![a1, a2], None).await;
        let peer = cache.get(&peer_id).await.expect("inserted");
        let first_seen = peer.first_seen;
        assert_eq!(peer.addresses.len(), 2);

        cache.add_from_connection(peer_id, vec![a2, a3], None).await;
        let peer = cache.get(&peer_id).await.expect("merged");
        assert_eq!(
            peer.addresses,
            vec![a2, a3, a1],
            "connected addrs at front, a2 not duplicated, a1 preserved"
        );
        assert_eq!(
            peer.first_seen, first_seen,
            "first_seen must not be overwritten"
        );
    }

    #[tokio::test]
    async fn add_from_connection_preserves_stats_and_token() {
        let temp_dir = TempDir::new().expect("tempdir");
        let cache = create_test_cache(&temp_dir).await;
        let peer_id = PeerId([51; 32]);
        let a1 = addr("203.0.113.5:9000");

        cache.add_from_connection(peer_id, vec![a1], None).await;
        cache
            .record_outcome(
                &peer_id,
                ConnectionOutcome {
                    success: true,
                    rtt_ms: Some(42),
                    capabilities_discovered: None,
                },
            )
            .await;
        cache.update_token(peer_id, vec![1, 2, 3]).await;

        cache
            .add_from_connection(peer_id, vec![addr("203.0.113.6:9001")], None)
            .await;
        let peer = cache.get(&peer_id).await.expect("merged");
        assert_eq!(peer.stats.success_count, 1, "stats survived merge");
        assert_eq!(
            peer.token.as_deref(),
            Some(&[1u8, 2, 3][..]),
            "token survived merge"
        );
    }

    #[tokio::test]
    async fn add_from_connection_caps_addresses_at_ten() {
        let temp_dir = TempDir::new().expect("tempdir");
        let cache = create_test_cache(&temp_dir).await;
        let peer_id = PeerId([52; 32]);
        let addrs: Vec<SocketAddr> = (0..8u16)
            .map(|i| format!("203.0.113.{}:{}", i + 1, 9000 + i).parse().unwrap())
            .collect();
        cache.add_from_connection(peer_id, addrs, None).await;

        let more: Vec<SocketAddr> = (8..15u16)
            .map(|i| format!("203.0.113.{}:{}", i + 1, 9000 + i).parse().unwrap())
            .collect();
        cache.add_from_connection(peer_id, more, None).await;
        let peer = cache.get(&peer_id).await.expect("merged");
        assert_eq!(peer.addresses.len(), 10, "address list capped at 10");
    }

    #[tokio::test]
    async fn add_from_connection_merges_capability_hints() {
        let temp_dir = TempDir::new().expect("tempdir");
        let cache = create_test_cache(&temp_dir).await;
        let peer_id = PeerId([53; 32]);

        let mut caps = PeerCapabilities::default();
        caps.hinted_supports_relay = true;
        cache
            .add_from_connection(peer_id, vec![addr("203.0.113.7:9000")], Some(caps))
            .await;
        let peer = cache.get(&peer_id).await.expect("inserted");
        assert!(peer.capabilities.hinted_supports_relay);
        assert!(!peer.capabilities.hinted_supports_coordination);

        let mut caps2 = PeerCapabilities::default();
        caps2.hinted_supports_coordination = true;
        cache
            .add_from_connection(peer_id, vec![], Some(caps2))
            .await;
        let peer = cache.get(&peer_id).await.expect("merged");
        assert!(
            peer.capabilities.hinted_supports_relay,
            "relay hint preserved"
        );
        assert!(
            peer.capabilities.hinted_supports_coordination,
            "coordination hint merged"
        );
    }

    // ========================================================================
    // Deliverable 4B: add_unverified_hint + netgroup cap + feeler
    // ========================================================================

    #[tokio::test]
    async fn add_unverified_hint_merges_address_without_stats_change() {
        let temp_dir = TempDir::new().expect("tempdir");
        let cache = create_test_cache(&temp_dir).await;
        let peer_id = PeerId([60; 32]);
        let a1 = addr("203.0.113.10:9000");

        cache.add_from_connection(peer_id, vec![a1], None).await;
        cache
            .record_outcome(
                &peer_id,
                ConnectionOutcome {
                    success: true,
                    rtt_ms: Some(10),
                    capabilities_discovered: None,
                },
            )
            .await;
        let before = cache.get(&peer_id).await.expect("exists");
        let before_seen = before.last_seen;
        let before_stats = before.stats.success_count;

        let a2 = addr("203.0.113.11:9001");
        cache.add_unverified_hint(peer_id, vec![a2]).await;
        let after = cache.get(&peer_id).await.expect("merged");
        assert!(after.addresses.contains(&a2), "address merged");
        assert_eq!(after.stats.success_count, before_stats, "stats untouched");
        assert_eq!(after.last_seen, before_seen, "last_seen untouched");
    }

    #[tokio::test]
    async fn add_unverified_hint_inserts_new_peer_when_netgroup_allows() {
        let temp_dir = TempDir::new().expect("tempdir");
        let config = BootstrapCacheConfig::builder()
            .cache_dir(temp_dir.path())
            .max_peers(100)
            .max_peers_per_netgroup(2)
            .min_peers_to_save(1)
            .build();
        let cache = BootstrapCache::open(config).await.expect("open");
        let a1 = addr("203.0.113.1:9000");

        cache.add_unverified_hint(PeerId([61; 32]), vec![a1]).await;
        assert!(cache.contains(&PeerId([61; 32])).await);
    }

    #[tokio::test]
    async fn add_unverified_hint_respects_netgroup_cap_for_new_inserts() {
        let temp_dir = TempDir::new().expect("tempdir");
        let config = BootstrapCacheConfig::builder()
            .cache_dir(temp_dir.path())
            .max_peers(100)
            .max_peers_per_netgroup(2)
            .min_peers_to_save(1)
            .build();
        let cache = BootstrapCache::open(config).await.expect("open");

        for i in 0..2u8 {
            cache
                .add_unverified_hint(
                    PeerId([70 + i; 32]),
                    vec![format!("198.51.100.{}:9000", i + 1).parse().unwrap()],
                )
                .await;
        }
        assert_eq!(cache.peer_count().await, 2);

        cache
            .add_unverified_hint(PeerId([80; 32]), vec![addr("198.51.100.99:9000")])
            .await;
        assert!(
            !cache.contains(&PeerId([80; 32])).await,
            "netgroup cap should block this insert"
        );
    }

    #[tokio::test]
    async fn add_unverified_hint_netgroup_exempt_for_non_global() {
        let temp_dir = TempDir::new().expect("tempdir");
        let config = BootstrapCacheConfig::builder()
            .cache_dir(temp_dir.path())
            .max_peers(100)
            .max_peers_per_netgroup(1)
            .min_peers_to_save(1)
            .build();
        let cache = BootstrapCache::open(config).await.expect("open");

        cache
            .add_unverified_hint(PeerId([90; 32]), vec![addr("127.0.0.1:9000")])
            .await;
        cache
            .add_unverified_hint(PeerId([91; 32]), vec![addr("127.0.0.1:9001")])
            .await;
        assert_eq!(
            cache.peer_count().await,
            2,
            "loopback addresses are exempt from netgroup cap"
        );
    }

    #[tokio::test]
    async fn select_feeler_candidate_returns_unverified_global_peer() {
        let temp_dir = TempDir::new().expect("tempdir");
        let cache = create_test_cache(&temp_dir).await;
        let unverified = PeerId([62; 32]);
        let verified = PeerId([63; 32]);

        cache
            .add_from_connection(unverified, vec![addr("203.0.113.20:9000")], None)
            .await;
        cache
            .observe_direct_reachability(verified, addr("203.0.113.21:9001"))
            .await;

        let candidate = cache.select_feeler_candidate().await;
        assert!(candidate.is_some(), "should find an unverified candidate");
        assert_eq!(
            candidate.expect("some").peer_id,
            unverified,
            "feeler should pick the unverified peer, not the verified one"
        );
    }

    #[tokio::test]
    async fn select_feeler_candidate_skips_loopback_only_peer() {
        let temp_dir = TempDir::new().expect("tempdir");
        let cache = create_test_cache(&temp_dir).await;

        cache
            .add_from_connection(PeerId([64; 32]), vec![addr("127.0.0.1:9000")], None)
            .await;
        assert!(
            cache.select_feeler_candidate().await.is_none(),
            "loopback-only peers are not feeler candidates"
        );
    }

    // ========================================================================
    // Deliverable 4B: Tried preference + netgroup diversity in selection
    // ========================================================================

    #[tokio::test]
    async fn select_peers_prefers_tried_over_new() {
        let temp_dir = TempDir::new().expect("tempdir");
        let cache = create_test_cache(&temp_dir).await;

        let tried_id = PeerId([100; 32]);
        let new_id = PeerId([101; 32]);

        cache
            .observe_direct_reachability(tried_id, addr("203.0.113.30:9000"))
            .await;
        {
            let mut data = cache.data.write().await;
            if let Some(p) = data.peers.get_mut(&tried_id.0) {
                p.quality_score = 0.5;
            }
        }

        let mut new = CachedPeer::new(
            new_id,
            vec![addr("203.0.113.31:9000")],
            PeerSource::Connection,
        );
        new.quality_score = 0.9;
        cache.upsert(new).await;

        let selected = cache.select_peers(1).await;
        assert_eq!(
            selected[0].peer_id, tried_id,
            "Tried peer should be preferred over higher-quality New peer"
        );
    }

    #[tokio::test]
    async fn select_peers_netgroup_diversity_among_tried() {
        let temp_dir = TempDir::new().expect("tempdir");
        let cache = create_test_cache(&temp_dir).await;

        // Use observe_direct_reachability through the cache API so that
        // refresh_cached_peer doesn't expire evidence due to clock jitter.
        for i in 0..3u8 {
            let pid = PeerId([110 + i; 32]);
            let a: SocketAddr = format!("198.51.100.{}:9000", i + 1).parse().unwrap();
            cache.observe_direct_reachability(pid, a).await;
            let mut data = cache.data.write().await;
            if let Some(p) = data.peers.get_mut(&pid.0) {
                p.quality_score = 1.0 - (i as f64 * 0.1);
            }
            drop(data);
        }

        let other_ng_id = PeerId([120; 32]);
        let other_ng_addr = addr("192.0.2.1:9000");
        cache
            .observe_direct_reachability(other_ng_id, other_ng_addr)
            .await;
        {
            let mut data = cache.data.write().await;
            if let Some(p) = data.peers.get_mut(&other_ng_id.0) {
                p.quality_score = 0.4;
            }
        }

        let selected = cache.select_peers(2).await;
        let ids: Vec<PeerId> = selected.iter().map(|p| p.peer_id).collect();
        let from_198_51 = ids
            .iter()
            .any(|id| [PeerId([110; 32]), PeerId([111; 32]), PeerId([112; 32])].contains(id));
        assert!(
            from_198_51,
            "one peer from 198.51.x netgroup should be selected, got: {:?}",
            ids
        );
        assert!(
            ids.contains(&other_ng_id),
            "peer from a different netgroup should be preferred for diversity"
        );
    }

    // ========================================================================
    // Deliverable 4C: dirty flag + persistence
    // ========================================================================

    #[tokio::test]
    async fn dirty_flag_set_on_mutation_cleared_on_save() {
        let temp_dir = TempDir::new().expect("tempdir");
        let cache = create_test_cache(&temp_dir).await;
        assert!(!cache.dirty.load(Ordering::Acquire));

        cache
            .add_from_connection(PeerId([65; 32]), vec![addr("203.0.113.40:9000")], None)
            .await;
        assert!(cache.dirty.load(Ordering::Acquire), "dirty after mutation");

        cache.save().await.expect("save");
        assert!(
            !cache.dirty.load(Ordering::Acquire),
            "dirty cleared after save"
        );
    }

    #[tokio::test]
    async fn dirty_flag_set_by_various_mutations() {
        let temp_dir = TempDir::new().expect("tempdir");
        let cache = create_test_cache(&temp_dir).await;
        let pid = PeerId([66; 32]);

        cache
            .upsert(CachedPeer::new(
                pid,
                vec![addr("203.0.113.41:9000")],
                PeerSource::Seed,
            ))
            .await;
        assert!(cache.dirty.load(Ordering::Acquire));
        cache.dirty.store(false, Ordering::Release);

        cache
            .observe_direct_reachability(pid, addr("203.0.113.41:9000"))
            .await;
        assert!(
            cache.dirty.load(Ordering::Acquire),
            "observe_direct_reachability"
        );
        cache.dirty.store(false, Ordering::Release);

        cache.update_token(pid, vec![42]).await;
        assert!(cache.dirty.load(Ordering::Acquire), "update_token");
        cache.dirty.store(false, Ordering::Release);

        cache.remove(&pid).await;
        assert!(cache.dirty.load(Ordering::Acquire), "remove");
    }

    // ========================================================================
    // Deliverable 4C: BLAKE3 + v1 → v2 migration
    // ========================================================================

    #[tokio::test]
    async fn persistence_blake3_roundtrip() {
        let temp_dir = TempDir::new().expect("tempdir");
        {
            let cache = create_test_cache(&temp_dir).await;
            for i in 0..5u8 {
                cache
                    .add_seed(
                        PeerId([i; 32]),
                        vec![format!("127.0.0.1:{}", 9000 + i as u16).parse().unwrap()],
                    )
                    .await;
            }
            cache.save().await.expect("save");
        }
        {
            let cache = create_test_cache(&temp_dir).await;
            assert_eq!(
                cache.peer_count().await,
                5,
                "all peers survive BLAKE3 roundtrip"
            );
        }
    }

    #[tokio::test]
    async fn persistence_v1_file_migrates_to_v2() {
        let temp_dir = TempDir::new().expect("tempdir");

        {
            let mut data = CacheData::new(super::super::persistence::generate_instance_id());
            data.version = 1;
            let peer = CachedPeer::new(
                PeerId([77; 32]),
                vec![addr("127.0.0.1:9077")],
                PeerSource::Seed,
            );
            data.peers.insert(peer.peer_id.0, peer);
            data.checksum = data.calculate_checksum_v1();
            let json = serde_json::to_string_pretty(&data).expect("serialize");
            std::fs::create_dir_all(temp_dir.path()).expect("mkdir");
            std::fs::write(
                temp_dir.path().join("bootstrap_cache.json"),
                json.as_bytes(),
            )
            .expect("write v1 file");
        }

        {
            let cache = create_test_cache(&temp_dir).await;
            assert_eq!(cache.peer_count().await, 1, "v1 data survived migration");
            assert!(cache.contains(&PeerId([77; 32])).await);

            cache.save().await.expect("save as v2");
        }

        {
            let cache = create_test_cache(&temp_dir).await;
            assert_eq!(cache.peer_count().await, 1, "v2 re-read works");
        }
    }

    // ========================================================================
    // P1-3: admit_by_netgroup bypass regression
    // ========================================================================

    #[tokio::test]
    async fn admit_by_netgroup_blocks_mixed_private_global_hint() {
        let temp_dir = TempDir::new().expect("tempdir");
        let config = BootstrapCacheConfig::builder()
            .cache_dir(temp_dir.path())
            .max_peers(100)
            .max_peers_per_netgroup(2)
            .min_peers_to_save(1)
            .build();
        let cache = BootstrapCache::open(config).await.expect("open");

        for i in 0..2u8 {
            cache
                .add_unverified_hint(
                    PeerId([130 + i; 32]),
                    vec![format!("198.51.100.{}:9000", i + 1).parse().unwrap()],
                )
                .await;
        }
        assert_eq!(cache.peer_count().await, 2);

        cache
            .add_unverified_hint(
                PeerId([140; 32]),
                vec![
                    addr("10.0.0.1:1"),         // private
                    addr("198.51.100.99:9000"), // global — 198.51 at cap
                ],
            )
            .await;
        assert!(
            !cache.contains(&PeerId([140; 32])).await,
            "mixed [private, global] hint must be blocked when the global netgroup is at cap"
        );
    }

    // ========================================================================
    // P1-4: unverified hint must not evict Tried peers
    // ========================================================================

    #[tokio::test]
    async fn add_unverified_hint_does_not_evict_tried_peers() {
        let temp_dir = TempDir::new().expect("tempdir");
        let config = BootstrapCacheConfig::builder()
            .cache_dir(temp_dir.path())
            .max_peers(5)
            .min_peers_to_save(1)
            .build();
        let cache = BootstrapCache::open(config).await.expect("open");

        for i in 0..5u8 {
            let a: SocketAddr = format!("203.0.113.{}:9000", i + 1).parse().unwrap();
            cache
                .observe_direct_reachability(PeerId([150 + i; 32]), a)
                .await;
        }
        assert_eq!(cache.peer_count().await, 5);

        cache
            .add_unverified_hint(PeerId([200; 32]), vec![addr("198.51.100.1:9000")])
            .await;

        assert_eq!(
            cache.peer_count().await,
            5,
            "cache full of Tried peers — hint must be dropped, not evict a Tried peer"
        );
        assert!(
            !cache.contains(&PeerId([200; 32])).await,
            "unverified hint should not have been inserted"
        );
        for i in 0..5u8 {
            assert!(
                cache.contains(&PeerId([150 + i; 32])).await,
                "Tried peer {} must survive",
                i
            );
        }
    }

    // ========================================================================
    // P1-5: address cap — connected address at front, hint sub-quota
    // ========================================================================

    #[tokio::test]
    async fn add_from_connection_puts_connected_address_at_front() {
        let temp_dir = TempDir::new().expect("tempdir");
        let cache = create_test_cache(&temp_dir).await;
        let peer_id = PeerId([160; 32]);
        let old_addrs: Vec<SocketAddr> = (0..9u16)
            .map(|i| format!("203.0.113.{}:{}", i + 1, 9000 + i).parse().unwrap())
            .collect();
        cache.add_from_connection(peer_id, old_addrs, None).await;

        let new_addr = addr("198.51.100.99:8000");
        cache
            .add_from_connection(peer_id, vec![new_addr], None)
            .await;
        let peer = cache.get(&peer_id).await.expect("exists");
        assert_eq!(
            peer.addresses[0], new_addr,
            "newest connected address must be at front"
        );
        assert!(peer.addresses.len() <= 10, "address list capped at 10");
    }

    #[tokio::test]
    async fn add_unverified_hint_respects_sub_quota() {
        let temp_dir = TempDir::new().expect("tempdir");
        let cache = create_test_cache(&temp_dir).await;
        let peer_id = PeerId([161; 32]);

        cache
            .add_from_connection(peer_id, vec![addr("203.0.113.1:9000")], None)
            .await;

        let hints: Vec<SocketAddr> = (0..15u16)
            .map(|i| {
                format!("198.51.100.{}:{}", i + 1, 8000 + i)
                    .parse()
                    .unwrap()
            })
            .collect();
        cache.add_unverified_hint(peer_id, hints).await;
        let peer = cache.get(&peer_id).await.expect("exists");
        assert!(
            peer.addresses.len() <= super::MAX_HINT_ADDRESSES_PER_PEER,
            "hints must not fill past the sub-quota (got {})",
            peer.addresses.len()
        );
        assert_eq!(
            peer.addresses[0],
            addr("203.0.113.1:9000"),
            "existing addresses must not be reordered by hints"
        );
    }

    // ========================================================================
    // P2-8: cleanup_stale marks dirty
    // ========================================================================

    #[tokio::test]
    async fn cleanup_stale_marks_dirty() {
        let temp_dir = TempDir::new().expect("tempdir");
        let config = BootstrapCacheConfig::builder()
            .cache_dir(temp_dir.path())
            .max_peers(100)
            .min_peers_to_save(1)
            .stale_threshold(std::time::Duration::from_secs(0))
            .build();
        let cache = BootstrapCache::open(config).await.expect("open");

        cache
            .add_seed(PeerId([170; 32]), vec![addr("203.0.113.1:9000")])
            .await;
        cache.save().await.expect("save");
        assert!(!cache.dirty.load(Ordering::Acquire));

        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        let removed = cache.cleanup_stale().await;
        assert!(removed > 0);
        assert!(
            cache.dirty.load(Ordering::Acquire),
            "cleanup_stale must set dirty when peers are removed"
        );
    }

    // ========================================================================
    // P2-12: feeler candidate backoff
    // ========================================================================

    #[tokio::test]
    async fn select_feeler_skips_recently_failed() {
        let temp_dir = TempDir::new().expect("tempdir");
        let cache = create_test_cache(&temp_dir).await;
        let peer_id = PeerId([180; 32]);
        cache
            .add_from_connection(peer_id, vec![addr("203.0.113.50:9000")], None)
            .await;
        cache.record_failure(&peer_id).await;

        let candidate = cache.select_feeler_candidate().await;
        assert!(
            candidate.is_none() || candidate.as_ref().map(|c| c.peer_id) != Some(peer_id),
            "feeler should skip recently failed peer"
        );
    }

    // ========================================================================
    // B1: address caps on new inserts, connected merges, and netgroup fanout
    // ========================================================================

    #[tokio::test]
    async fn add_unverified_hint_caps_new_peer_and_netgroups() {
        let temp_dir = TempDir::new().expect("tempdir");
        let config = BootstrapCacheConfig::builder()
            .cache_dir(temp_dir.path())
            .max_peers(200)
            .max_peers_per_netgroup(32)
            .min_peers_to_save(1)
            .build();
        let cache = BootstrapCache::open(config).await.expect("open");

        // 32 attacker hint peers each advertising 200 distinct /16 netgroups.
        for peer_idx in 0..32u8 {
            let addrs: Vec<SocketAddr> = (0..200u16)
                .map(|j| {
                    let a = 1 + (j / 250) as u8;
                    let b = (j % 250) as u8;
                    // Use globally routable 198.x / 203.x / 45.x ranges via (45 + a, b)
                    SocketAddr::from(([45 + a, b, 1, peer_idx.saturating_add(1)], 9000))
                })
                .collect();
            cache
                .add_unverified_hint(PeerId([peer_idx; 32]), addrs)
                .await;
            let stored = cache
                .get(&PeerId([peer_idx; 32]))
                .await
                .expect("hint peer inserted");
            assert_eq!(
                stored.addresses.len(),
                super::MAX_HINT_ADDRESSES_PER_PEER,
                "new hint peer must be capped at MAX_HINT_ADDRESSES_PER_PEER"
            );
        }

        // Netgroup index 100 (46.100.x.x — advertised by all 32 attacker hints
        // beyond their first 6 stored addresses) must NOT have been saturated.
        let honest_id = PeerId([250; 32]);
        let honest_addr = SocketAddr::from(([46, 100, 1, 99], 9000));
        cache
            .add_unverified_hint(honest_id, vec![honest_addr])
            .await;
        assert!(
            cache.contains(&honest_id).await,
            "honest hint in an untouched netgroup must be admitted"
        );
    }

    #[tokio::test]
    async fn add_from_connection_caps_new_and_merged_addresses() {
        let temp_dir = TempDir::new().expect("tempdir");
        let cache = create_test_cache(&temp_dir).await;

        let peer_new = PeerId([190; 32]);
        let fifty_addrs: Vec<SocketAddr> = (0..50u16)
            .map(|i| SocketAddr::from(([203, 0, 113, (i % 250) as u8 + 1], 9000 + i)))
            .collect();
        cache
            .add_from_connection(peer_new, fifty_addrs.clone(), None)
            .await;
        let stored_new = cache.get(&peer_new).await.expect("new peer");
        assert_eq!(
            stored_new.addresses.len(),
            super::MAX_ADDRESSES_PER_PEER,
            "new connection peer must be capped at MAX_ADDRESSES_PER_PEER"
        );

        let more_fifty: Vec<SocketAddr> = (0..50u16)
            .map(|i| SocketAddr::from(([198, 51, 100, (i % 250) as u8 + 1], 10000 + i)))
            .collect();
        cache
            .add_from_connection(peer_new, more_fifty.clone(), None)
            .await;
        let stored_merged = cache.get(&peer_new).await.expect("merged peer");
        assert_eq!(
            stored_merged.addresses.len(),
            super::MAX_ADDRESSES_PER_PEER,
            "merged connection peer must be capped at MAX_ADDRESSES_PER_PEER"
        );
        assert_eq!(
            stored_merged.addresses[0], more_fifty[0],
            "newest connected address stays at front"
        );
    }

    #[tokio::test]
    async fn add_unverified_hint_noop_does_not_mark_dirty() {
        let temp_dir = TempDir::new().expect("tempdir");
        let cache = create_test_cache(&temp_dir).await;
        let peer_id = PeerId([191; 32]);
        let a = addr("203.0.113.191:9000");

        cache.add_unverified_hint(peer_id, vec![a]).await;
        cache.save().await.expect("save");
        assert!(!cache.dirty.load(Ordering::Acquire));

        // Re-adding the exact same hint is a no-op and must not mark dirty.
        cache.add_unverified_hint(peer_id, vec![a]).await;
        assert!(
            !cache.dirty.load(Ordering::Acquire),
            "no-op hint must not mark cache dirty"
        );
    }

    // ========================================================================
    // B4: concurrent save serialisation + error dirty restoration
    // ========================================================================

    #[tokio::test]
    async fn concurrent_saves_without_file_locking_do_not_collide() {
        let temp_dir = TempDir::new().expect("tempdir");
        let config = BootstrapCacheConfig::builder()
            .cache_dir(temp_dir.path())
            .enable_file_locking(false)
            .min_peers_to_save(1)
            .build();
        let cache = Arc::new(BootstrapCache::open(config).await.expect("open"));
        cache
            .add_seed(PeerId([192; 32]), vec![addr("203.0.113.192:9000")])
            .await;

        let mut handles = Vec::new();
        for _ in 0..32 {
            let c = Arc::clone(&cache);
            handles.push(tokio::spawn(async move { c.save().await }));
        }
        for handle in handles {
            handle
                .await
                .expect("task join")
                .expect("concurrent save without flock must succeed");
        }

        let reopened = BootstrapCache::open(
            BootstrapCacheConfig::builder()
                .cache_dir(temp_dir.path())
                .enable_file_locking(false)
                .min_peers_to_save(1)
                .build(),
        )
        .await
        .expect("reopen");
        assert!(reopened.contains(&PeerId([192; 32])).await);
    }

    #[tokio::test]
    async fn save_error_restores_dirty_flag() {
        let temp_dir = TempDir::new().expect("tempdir");
        let cache = create_test_cache(&temp_dir).await;
        cache
            .add_seed(PeerId([193; 32]), vec![addr("203.0.113.193:9000")])
            .await;
        assert!(cache.dirty.load(Ordering::Acquire));

        // Replace target file path with a directory so atomic rename fails.
        let target = temp_dir.path().join("bootstrap_cache.json");
        std::fs::create_dir(&target).expect("create blocking dir");

        let res = cache.save().await;
        assert!(res.is_err(), "save should fail when target is a directory");
        assert!(
            cache.dirty.load(Ordering::Acquire),
            "dirty flag must be restored after a failed save"
        );
    }

    #[tokio::test]
    async fn add_unverified_hint_merge_enforces_netgroup_cap() {
        let temp_dir = TempDir::new().expect("tempdir");
        let config = BootstrapCacheConfig::builder()
            .cache_dir(temp_dir.path())
            .max_peers(200)
            .max_peers_per_netgroup(2)
            .min_peers_to_save(1)
            .build();
        let cache = BootstrapCache::open(config).await.expect("open");

        let target_ng_prefix = [198u8, 51u8];
        // Two-step attack: insert 20 unverified peers in distinct decoy /16s,
        // then try to merge an address from target_ng_prefix onto every peer.
        for i in 0..20u8 {
            let pid = PeerId([210 + i; 32]);
            let decoy = SocketAddr::from(([46, i + 1, 1, 1], 9000));
            let target =
                SocketAddr::from(([target_ng_prefix[0], target_ng_prefix[1], 100, i + 1], 9000));
            cache.add_unverified_hint(pid, vec![decoy]).await;
            cache.add_unverified_hint(pid, vec![target]).await;
        }

        // At most max_peers_per_netgroup (2) unverified peers may hold target /16.
        let mut target_holders = 0usize;
        for i in 0..20u8 {
            let peer = cache
                .get(&PeerId([210 + i; 32]))
                .await
                .expect("peer present");
            if peer.addresses.iter().any(|a| {
                super::super::selection::netgroup_key(*a)
                    == Some(super::super::selection::NetgroupKey::V4(target_ng_prefix))
            }) {
                target_holders += 1;
            }
        }
        assert_eq!(
            target_holders, 2,
            "hint merge into existing unverified peers must enforce max_peers_per_netgroup"
        );
    }
}
