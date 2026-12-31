//! Bootstrap seed links: which peers are seeds, how many to dial, and when a
//! healthy node closes the links it no longer needs (#2892).

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use ant_quic::PeerId;
use rand::seq::SliceRandom;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::network::{normalize_v4_mapped_addr, NetworkNode, PeerOrigin, SeedPeerPin};

/// Ports every seed host listens on. A seed IP with any other port is a relay
/// allocation, so it names the relayed peer and not the seed.
const SEED_PORTS: [u16; 2] = [443, 5483];

/// Preferred seed listener port (ADR-0011).
pub(crate) const PRIMARY_SEED_PORT: u16 = 443;

/// Seed listeners dialled at the same time.
const SEED_DIAL_BATCH: usize = 2;

/// Admitted non-seed peers a node needs before it closes a seed link.
const SHED_MIN_NON_SEED_PEERS: usize = 6;

/// How long the node must hold [`SHED_MIN_NON_SEED_PEERS`] first.
const SHED_STABILITY_WINDOW: Duration = Duration::from_secs(60);

const SHED_CHECK_INTERVAL: Duration = Duration::from_secs(15);

/// How long duplicate-host shedding waits for an unadmitted `:443` link to
/// receive its plane admission verdict before dropping the unadmitted link.
const SHED_DUPLICATE_PRIMARY_WAIT: Duration = Duration::from_secs(30);

/// A shed link that comes back (the seed can dial us) stays open this long, so
/// the two ends do not close and redial in a loop.
const SHED_RETRY_INTERVAL: Duration = Duration::from_secs(30 * 60);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum SeedHost {
    Ip(IpAddr),
    Peer(PeerId),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum DialHostKey {
    Ip(IpAddr),
    Addr(SocketAddr),
}

/// Maps every seed-port IP in a dual-stack pin component to its minimum IP so
/// `:443` and `:5483` listeners on the same physical host share one host key
/// even across IPv4 and IPv6.
fn canonical_host_ips(pins: &[SeedPeerPin]) -> HashMap<IpAddr, IpAddr> {
    let mut by_peer: HashMap<[u8; 32], Vec<IpAddr>> = HashMap::new();
    for pin in pins {
        let Ok(addr) = pin.addr.parse::<SocketAddr>() else {
            continue;
        };
        let addr = normalize_v4_mapped_addr(addr);
        if !SEED_PORTS.contains(&addr.port()) {
            continue;
        }
        for id in pin.expected_peer_ids {
            by_peer.entry(**id).or_default().push(addr.ip());
        }
    }
    let mut groups: Vec<HashSet<IpAddr>> = Vec::new();
    for ips in by_peer.into_values() {
        let mut merged: HashSet<IpAddr> = ips.into_iter().collect();
        let mut i = 0;
        while i < groups.len() {
            if groups[i].iter().any(|ip| merged.contains(ip)) {
                merged.extend(groups.swap_remove(i));
            } else {
                i += 1;
            }
        }
        groups.push(merged);
    }
    let mut canonical = HashMap::new();
    for group in groups {
        if let Some(&canon) = group.iter().min() {
            for ip in group {
                canonical.insert(ip, canon);
            }
        }
    }
    canonical
}

fn dial_host_key(addr: SocketAddr, canonical: &HashMap<IpAddr, IpAddr>) -> DialHostKey {
    let norm = normalize_v4_mapped_addr(addr);
    if SEED_PORTS.contains(&norm.port()) {
        DialHostKey::Ip(canonical.get(&norm.ip()).copied().unwrap_or(norm.ip()))
    } else {
        DialHostKey::Addr(norm)
    }
}

/// Recognises the configured bootstrap seeds by address and pinned identity.
#[derive(Debug, Clone)]
pub(crate) struct SeedIndex {
    addrs: HashSet<SocketAddr>,
    ips: HashSet<IpAddr>,
    ids: HashSet<[u8; 32]>,
    pins: &'static [SeedPeerPin],
    canonical_ips: HashMap<IpAddr, IpAddr>,
    /// Canonical IPs of configured seed hosts that listen on a seed port
    /// (`:443` or `:5483`). Restricts same-host deduplication to configured
    /// seeds so unrelated peers sharing a NAT IP on ports 443/5483 stay distinct.
    seed_host_ips: HashSet<IpAddr>,
}

impl Default for SeedIndex {
    fn default() -> Self {
        Self::new(&[], &[])
    }
}

/// The identities pinned at the addresses that `matches` accepts.
fn pinned_ids(pins: &[SeedPeerPin], matches: impl Fn(SocketAddr) -> bool) -> HashSet<[u8; 32]> {
    pins.iter()
        .filter(|pin| pin.addr.parse::<SocketAddr>().is_ok_and(&matches))
        .flat_map(|pin| pin.expected_peer_ids.iter().map(|id| **id))
        .collect()
}

impl SeedIndex {
    pub(crate) fn new(bootstrap_nodes: &[SocketAddr], pins: &'static [SeedPeerPin]) -> Self {
        let mut index = Self {
            addrs: HashSet::new(),
            ips: HashSet::new(),
            ids: HashSet::new(),
            pins,
            canonical_ips: canonical_host_ips(pins),
            seed_host_ips: HashSet::new(),
        };
        index.extend_bootstrap(bootstrap_nodes, pins);
        index
    }

    pub(crate) fn extend_bootstrap(
        &mut self,
        bootstrap_nodes: &[SocketAddr],
        pins: &'static [SeedPeerPin],
    ) {
        if self.pins.is_empty() && !pins.is_empty() {
            self.pins = pins;
            self.canonical_ips = canonical_host_ips(pins);
            // Recompute canonical seed host IPs under the newly attached pins.
            self.seed_host_ips = self
                .addrs
                .iter()
                .filter(|addr| SEED_PORTS.contains(&addr.port()))
                .map(|addr| {
                    let ip = addr.ip();
                    self.canonical_ips.get(&ip).copied().unwrap_or(ip)
                })
                .collect();
        }
        for &raw in bootstrap_nodes {
            let norm = normalize_v4_mapped_addr(raw);
            self.addrs.insert(norm);
            self.ips.insert(norm.ip());
            if SEED_PORTS.contains(&norm.port()) {
                let ip = norm.ip();
                let canon = self.canonical_ips.get(&ip).copied().unwrap_or(ip);
                self.seed_host_ips.insert(canon);
            }
        }
        self.ids = pinned_ids(self.pins, |addr| self.is_seed_addr(addr));
    }

    /// Canonical physical host IP for a configured seed address on a seed port
    /// (`:443` or `:5483`). Returns `None` for non-seed ports or IPs that are
    /// not configured bootstrap seeds.
    pub(crate) fn seed_host_key(&self, addr: SocketAddr) -> Option<IpAddr> {
        let norm = normalize_v4_mapped_addr(addr);
        if !SEED_PORTS.contains(&norm.port()) {
            return None;
        }
        let canon = self
            .canonical_ips
            .get(&norm.ip())
            .copied()
            .unwrap_or(norm.ip());
        self.seed_host_ips.contains(&canon).then_some(canon)
    }

    /// Whether `a` and `b` refer to the same physical configured seed host
    /// (exact normalized match, `:443`/`:5483` on the same configured seed IP,
    /// or dual-stack IPs linked by `pins` for a configured seed host).
    pub(crate) fn same_seed_host(&self, a: SocketAddr, b: SocketAddr) -> bool {
        let a = normalize_v4_mapped_addr(a);
        let b = normalize_v4_mapped_addr(b);
        if a == b {
            return true;
        }
        match (self.seed_host_key(a), self.seed_host_key(b)) {
            (Some(ha), Some(hb)) => ha == hb,
            _ => false,
        }
    }

    /// Whether `a` and `b` refer to the same seed listener (exact normalized
    /// match, or dual-stack addresses on the same configured seed host and the
    /// same seed port).
    pub(crate) fn same_seed_listener(&self, a: SocketAddr, b: SocketAddr) -> bool {
        let a = normalize_v4_mapped_addr(a);
        let b = normalize_v4_mapped_addr(b);
        if a == b {
            return true;
        }
        a.port() == b.port() && self.same_seed_host(a, b)
    }

    pub(crate) fn is_seed_addr(&self, addr: SocketAddr) -> bool {
        let addr = normalize_v4_mapped_addr(addr);
        self.addrs.contains(&addr)
            || (SEED_PORTS.contains(&addr.port()) && self.ips.contains(&addr.ip()))
    }

    /// Whether a cached row belongs to a seed. A seed address that the row's
    /// identity mismatches under #1112 is stale data and proves nothing.
    pub(crate) fn is_seed_row(&self, peer_id: &PeerId, addresses: &[SocketAddr]) -> bool {
        self.ids.contains(&peer_id.0)
            || addresses.iter().any(|addr| {
                self.is_seed_addr(*addr)
                    && !crate::cached_addr_pinned_mismatch(self.pins, peer_id, addr)
            })
    }

    fn is_seed_origin(&self, origin: &PeerOrigin) -> bool {
        self.ids.contains(&origin.peer_id.0)
            || origin
                .remote_addr
                .is_some_and(|addr| self.is_seed_addr(addr))
    }

    /// The seed addresses `peer_id` answers at: those pinned to it, and the
    /// address of its link when that is a seed address.
    fn addrs_of(&self, peer_id: &PeerId, remote: Option<SocketAddr>) -> Vec<SocketAddr> {
        let mut addrs: Vec<SocketAddr> = self
            .pins
            .iter()
            .filter(|pin| pin.expected_peer_ids.iter().any(|id| **id == peer_id.0))
            .filter_map(|pin| pin.addr.parse::<SocketAddr>().ok())
            .map(normalize_v4_mapped_addr)
            .filter(|addr| self.is_seed_addr(*addr))
            .collect();
        if let Some(remote) = remote
            .map(normalize_v4_mapped_addr)
            .filter(|addr| self.is_seed_addr(*addr) && !addrs.contains(addr))
        {
            addrs.push(remote);
        }
        addrs
    }

    fn host_of(&self, peer_id: &PeerId, remote: Option<SocketAddr>) -> SeedHost {
        let mut seed_ips = self
            .addrs_of(peer_id, remote)
            .into_iter()
            .filter(|addr| SEED_PORTS.contains(&addr.port()))
            .map(|addr| {
                let ip = addr.ip();
                self.canonical_ips.get(&ip).copied().unwrap_or(ip)
            });
        match seed_ips.next() {
            Some(first) => SeedHost::Ip(seed_ips.fold(first, IpAddr::min)),
            None => SeedHost::Peer(*peer_id),
        }
    }

    fn is_primary_port(&self, peer_id: &PeerId, remote: Option<SocketAddr>) -> bool {
        if let Some(addr) = remote.map(normalize_v4_mapped_addr) {
            if self.is_seed_addr(addr) {
                return addr.port() == PRIMARY_SEED_PORT;
            }
        }
        self.addrs_of(peer_id, remote)
            .iter()
            .any(|addr| addr.port() == PRIMARY_SEED_PORT)
    }
}

const SEED_EVIDENCE_SEEN_CAP: usize = 64;

#[derive(Debug)]
struct SeedSeenLru {
    cap: usize,
    order: VecDeque<[u8; 32]>,
    members: HashSet<[u8; 32]>,
}

impl SeedSeenLru {
    fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            order: VecDeque::new(),
            members: HashSet::new(),
        }
    }

    fn insert(&mut self, peer: [u8; 32]) {
        if self.members.contains(&peer) {
            if let Some(pos) = self.order.iter().position(|p| *p == peer) {
                self.order.remove(pos);
            }
            self.order.push_back(peer);
            return;
        }
        if self.order.len() >= self.cap {
            if let Some(evicted) = self.order.pop_front() {
                self.members.remove(&evicted);
            }
        }
        self.order.push_back(peer);
        self.members.insert(peer);
    }

    fn contains(&self, peer: &[u8; 32]) -> bool {
        self.members.contains(peer)
    }
}

/// Seed matching state for proactive reconnect classification (#2595).
#[derive(Debug)]
pub(crate) struct SeedEvidence {
    index: SeedIndex,
    seen: std::sync::Mutex<SeedSeenLru>,
}

impl SeedEvidence {
    pub(crate) fn new(bootstrap_nodes: &[SocketAddr], pins: &'static [SeedPeerPin]) -> Self {
        Self {
            index: SeedIndex::new(bootstrap_nodes, pins),
            seen: std::sync::Mutex::new(SeedSeenLru::new(SEED_EVIDENCE_SEEN_CAP)),
        }
    }

    pub(crate) fn note_connected(&self, peer_id: &PeerId, address: SocketAddr) {
        if self.index.is_seed_row(peer_id, &[address]) {
            let mut seen = self
                .seen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            seen.insert(peer_id.0);
        }
    }

    pub(crate) fn try_is_seen(&self, peer_id: &[u8; 32]) -> Result<bool, ()> {
        let seen = self.seen.try_lock().map_err(|_| ())?;
        Ok(seen.contains(peer_id))
    }

    pub(crate) fn is_seed_row(&self, peer_id: &PeerId, addresses: &[SocketAddr]) -> bool {
        self.index.is_seed_row(peer_id, addresses)
    }

    #[cfg(test)]
    pub(crate) fn lock_seen_for_test(&self) -> SeedSeenLockGuard<'_> {
        SeedSeenLockGuard(
            self.seen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }
}

#[cfg(test)]
pub(crate) struct SeedSeenLockGuard<'a>(#[allow(dead_code)] std::sync::MutexGuard<'a, SeedSeenLru>);

/// One physical seed host to dial: its `:443` dual-stack addresses followed by
/// any `:5483` fallback addresses on the same host, or one custom-port address.
pub(crate) type SeedDialUnit = Vec<SocketAddr>;

/// Random dial order with every `:443`-capable host before fallback-only hosts.
/// Addresses on the same physical seed host collapse into one unit so a host is
/// not dialled twice while preserving port and dual-stack fallback.
pub(crate) fn seed_dial_units(
    addrs: &[SocketAddr],
    pins: &[SeedPeerPin],
) -> VecDeque<SeedDialUnit> {
    let canonical = canonical_host_ips(pins);
    let mut host_order: Vec<DialHostKey> = Vec::new();
    let mut by_host: HashMap<DialHostKey, Vec<SocketAddr>> = HashMap::new();

    for &addr in addrs {
        let norm = normalize_v4_mapped_addr(addr);
        let key = dial_host_key(norm, &canonical);
        let entry = by_host.entry(key).or_insert_with(|| {
            host_order.push(key);
            Vec::new()
        });
        if !entry.contains(&norm) {
            entry.push(norm);
        }
    }

    let mut primary_units = Vec::new();
    let mut fallback_units = Vec::new();
    for key in host_order {
        let mut unit = by_host.remove(&key).unwrap_or_default();
        unit.sort_by_key(|addr| addr.port() != PRIMARY_SEED_PORT);
        if is_443(&unit) {
            primary_units.push(unit);
        } else {
            fallback_units.push(unit);
        }
    }

    let mut rng = rand::thread_rng();
    primary_units.shuffle(&mut rng);
    fallback_units.shuffle(&mut rng);

    let mut units = VecDeque::with_capacity(primary_units.len() + fallback_units.len());
    units.extend(primary_units);
    units.extend(fallback_units);
    units
}

/// Take the next batch: at most [`SEED_DIAL_BATCH`] physical host units, no
/// more than `needed`, keeping `:443`-capable host units separate from
/// fallback-only units. Within each unit, Phase 2 stages `:443` before `:5483`.
pub(crate) fn next_seed_batch(
    units: &mut VecDeque<SeedDialUnit>,
    needed: usize,
) -> Vec<SeedDialUnit> {
    let Some(class) = units.front().map(is_443) else {
        return Vec::new();
    };
    let count = units
        .iter()
        .take(needed.min(SEED_DIAL_BATCH))
        .take_while(|unit| is_443(unit) == class)
        .count();
    units.drain(..count).collect()
}

fn is_443(unit: &SeedDialUnit) -> bool {
    unit.first()
        .is_some_and(|addr| addr.port() == PRIMARY_SEED_PORT)
}

/// What one Phase 2 run did.
#[derive(Debug, Default)]
pub(crate) struct SeedDialReport {
    pub(crate) dialled: usize,
    pub(crate) untried: usize,
    pub(crate) failed: Vec<SocketAddr>,
}

impl SeedDialReport {
    /// Whether another run can reach a seed this one did not try. A run that
    /// dialled nothing had enough usable peers, and would again.
    pub(crate) fn can_continue(&self) -> bool {
        self.untried > 0 && self.dialled > 0
    }
}

/// One connected peer, as the shedding decision sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LinkedPeer {
    peer_id: PeerId,
    remote_addr: Option<SocketAddr>,
    seed: bool,
    host: Option<SeedHost>,
    primary_port: bool,
    admitted: bool,
    /// Why shedding must not close this link.
    keep: Option<KeepReason>,
    /// The `keep_reason` that `GET /network/status` shows for this link.
    reported: Option<KeepReason>,
}

/// Why shedding leaves a seed link open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeepReason {
    OperatorPinned,
    ShedRecently,
    RelayHost,
    RelaySession,
}

impl KeepReason {
    const fn as_str(self) -> &'static str {
        match self {
            Self::OperatorPinned => "operator_pinned",
            Self::ShedRecently => "shed_recently",
            Self::RelayHost => "relay_host",
            Self::RelaySession => "relay_session",
        }
    }

    const fn prefers_keeping(self) -> bool {
        matches!(
            self,
            Self::OperatorPinned | Self::RelayHost | Self::RelaySession
        )
    }
}

/// What this node knows about one seed link when it decides whether to keep it.
#[derive(Debug, Clone, Copy, Default)]
struct KeepFacts {
    operator_pinned: bool,
    relay_host: bool,
    relay_session: bool,
    /// Some link to the same physical host, this one included, carries a relay
    /// session.
    host_has_relay_session: bool,
    shed_recently: bool,
}

impl KeepFacts {
    fn reported(self) -> Option<KeepReason> {
        if self.operator_pinned {
            Some(KeepReason::OperatorPinned)
        } else if self.relay_host {
            Some(KeepReason::RelayHost)
        } else if self.relay_session {
            Some(KeepReason::RelaySession)
        } else if self.shed_recently {
            Some(KeepReason::ShedRecently)
        } else {
            None
        }
    }

    /// As [`Self::reported`], but a relay-host match does not protect a link
    /// whose sibling on the same host is the one carrying the relay session.
    fn shedding(self) -> Option<KeepReason> {
        Self {
            relay_host: self.relay_host && (self.relay_session || !self.host_has_relay_session),
            ..self
        }
        .reported()
    }
}

/// The seed links the last shedding check saw, for `GET /network/status`.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub(crate) struct SeedLinksSnapshot {
    pub(crate) connected_seeds: usize,
    pub(crate) non_seed_peers: usize,
    /// Set when this node is a seed and keeps every seed link.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) kept_all_reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) seeds: Vec<SeedLinkState>,
}

/// One connected seed link. Without a `keep_reason`, the link closes at a later
/// check: as a duplicate of another link to the same host, or once the node has
/// held enough admitted non-seed peers for the stability window. A `relay_host`
/// link can also close when a sibling on that host carries the relay session.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub(crate) struct SeedLinkState {
    pub(crate) peer_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) keep_reason: Option<&'static str>,
}

fn snapshot(peers: &[LinkedPeer], kept_all: Option<&'static str>) -> SeedLinksSnapshot {
    let last = connected_seeds(peers) == 1;
    let seeds: Vec<SeedLinkState> = peers
        .iter()
        .filter(|p| p.seed)
        .map(|p| SeedLinkState {
            peer_id: hex::encode(p.peer_id.0),
            keep_reason: kept_all
                .or(p.reported.map(KeepReason::as_str))
                .or(last.then_some("last_seed_link")),
        })
        .collect();
    SeedLinksSnapshot {
        connected_seeds: seeds.len(),
        non_seed_peers: admitted_non_seed_peers(peers),
        kept_all_reason: kept_all,
        seeds,
    }
}

fn admitted_non_seed_peers(peers: &[LinkedPeer]) -> usize {
    peers.iter().filter(|p| p.admitted && !p.seed).count()
}

fn connected_seeds(peers: &[LinkedPeer]) -> usize {
    peers.iter().filter(|p| p.seed).count()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShedKind {
    Duplicate(SeedHost),
    Healthy,
}

/// Pick a redundant seed link when the node holds more than one connection to
/// the same physical seed host (for example `:443` and `:5483` on one IP).
///
/// Hosts in `waiting_hosts` currently have an unadmitted `:443` link still
/// within [`SHED_DUPLICATE_PRIMARY_WAIT`]; we protect that `:443` link and one
/// sibling until the verdict arrives or the wait expires, while still shedding
/// any 3rd+ duplicate link on the same host.
fn duplicate_seed_link_to_shed<'a>(
    peers: &'a [LinkedPeer],
    waiting_hosts: &HashSet<SeedHost>,
) -> Option<(&'a LinkedPeer, SeedHost)> {
    let mut by_host: Vec<(SeedHost, Vec<&LinkedPeer>)> = Vec::new();
    for peer in peers.iter().filter(|p| p.seed) {
        let Some(host) = peer.host else {
            continue;
        };
        if let Some((_, group)) = by_host.iter_mut().find(|(h, _)| *h == host) {
            group.push(peer);
        } else {
            by_host.push((host, vec![peer]));
        }
    }

    for (host, group) in by_host {
        if group.len() < 2 {
            continue;
        }
        if waiting_hosts.contains(&host) {
            if group.len() == 2 {
                continue;
            }
            let primary_waiting = group
                .iter()
                .copied()
                .find(|p| p.primary_port && !p.admitted)
                .map(|p| p.peer_id);
            let best_sibling = group
                .iter()
                .copied()
                .enumerate()
                .filter(|(_, p)| Some(p.peer_id) != primary_waiting)
                .max_by_key(|(idx, p)| {
                    (
                        p.keep.is_some_and(KeepReason::prefers_keeping),
                        p.admitted,
                        p.primary_port,
                        std::cmp::Reverse(*idx),
                    )
                })
                .map(|(_, p)| p.peer_id);
            if let Some(extra) = group
                .iter()
                .copied()
                .filter(|p| {
                    Some(p.peer_id) != primary_waiting
                        && Some(p.peer_id) != best_sibling
                        && p.keep.is_none()
                })
                .min_by_key(|p| (p.admitted, p.primary_port))
            {
                return Some((extra, host));
            }
            continue;
        }
        let survivor = group
            .iter()
            .copied()
            .enumerate()
            .max_by_key(|(idx, p)| {
                (
                    p.keep.is_some_and(KeepReason::prefers_keeping),
                    p.admitted,
                    p.primary_port,
                    std::cmp::Reverse(*idx),
                )
            })
            .map(|(_, p)| p)?;
        if let Some(duplicate) = group
            .iter()
            .copied()
            .filter(|p| p.peer_id != survivor.peer_id && p.keep.is_none())
            .min_by_key(|p| (p.admitted, p.primary_port))
        {
            return Some((duplicate, host));
        }
    }
    None
}

/// The seed link to close now, if any. `healthy_for` is how long the node has
/// held enough admitted non-seed peers. Duplicate links to the same physical
/// seed host are shed immediately (leaving one link to that host open); excess
/// distinct seed hosts always keep at least one seed link to avoid permanent
/// islands and preserve Tier 1 coordinator hints (#2892).
fn seed_link_to_shed_with_wait<'a>(
    peers: &'a [LinkedPeer],
    healthy_for: Duration,
    waiting_hosts: &HashSet<SeedHost>,
) -> Option<(&'a LinkedPeer, ShedKind)> {
    if let Some((duplicate, host)) = duplicate_seed_link_to_shed(peers, waiting_hosts) {
        return Some((duplicate, ShedKind::Duplicate(host)));
    }
    if healthy_for < SHED_STABILITY_WINDOW
        || admitted_non_seed_peers(peers) < SHED_MIN_NON_SEED_PEERS
        || connected_seeds(peers) <= 1
    {
        return None;
    }
    peers
        .iter()
        .filter(|p| {
            p.seed && p.keep.is_none() && !p.host.is_some_and(|h| waiting_hosts.contains(&h))
        })
        .min_by_key(|p| (p.admitted, p.primary_port))
        .map(|p| (p, ShedKind::Healthy))
}

#[cfg(test)]
fn seed_link_to_shed(peers: &[LinkedPeer], healthy_for: Duration) -> Option<&LinkedPeer> {
    seed_link_to_shed_with_wait(peers, healthy_for, &HashSet::new()).map(|(p, _)| p)
}

/// The connected peers that may host this node's relay address `relay`.
///
/// A dual-stack seed can serve an IPv4 relay address over an IPv6 link, so its
/// pinned identities count too. The result can be empty: a relay host that this
/// cannot identify is still kept by [`NetworkNode::carries_relay_session`].
fn relay_hosts(relay: IpAddr, peers: &[PeerOrigin], pins: &[SeedPeerPin]) -> HashSet<PeerId> {
    let ids_at_relay = pinned_ids(pins, |addr| addr.ip() == relay);
    peers
        .iter()
        .filter(|peer| {
            ids_at_relay.contains(&peer.peer_id.0)
                || (peer.direct
                    && peer.remote_addr.is_some_and(|addr| {
                        NetworkNode::remote_ip_matches_relay_host(addr.ip(), relay)
                    }))
        })
        .map(|peer| peer.peer_id)
        .collect()
}

/// Why this node keeps all its seed links, if it does. Only a seed does; a
/// `Full` participation mode does not make a node a seed (#2907).
async fn keeps_seed_links(network: &NetworkNode, seeds: &SeedIndex) -> Option<&'static str> {
    if network.is_pinned_seed() {
        return Some("compiled_in_seed");
    }
    let bound = network.bound_addr().await?;
    let listens_on_seed_addr = seeds.is_seed_addr(bound)
        || crate::collect_local_interface_addrs(bound.port())
            .into_iter()
            .any(|addr| seeds.is_seed_addr(addr));
    listens_on_seed_addr.then_some("listens_on_seed_address")
}

async fn linked_peers(
    network: &NetworkNode,
    seeds: &SeedIndex,
    pins: &[SeedPeerPin],
    recently_shed: &HashMap<PeerId, Instant>,
) -> Vec<LinkedPeer> {
    let origins = network.connected_peer_origins().await;
    let relay_hosts = network
        .relay_public_addr()
        .map(|relay| relay_hosts(relay.ip(), &origins, pins))
        .unwrap_or_default();
    let mut seed_meta = Vec::with_capacity(origins.len());
    let mut hosts_with_relay_session: HashSet<SeedHost> = HashSet::new();
    for origin in &origins {
        let seed = seeds.is_seed_origin(origin);
        let host = seed.then(|| seeds.host_of(&origin.peer_id, origin.remote_addr));
        let carries_relay = seed && network.carries_relay_session(&origin.peer_id).await;
        if carries_relay {
            if let Some(h) = host {
                hosts_with_relay_session.insert(h);
            }
        }
        seed_meta.push((seed, host, carries_relay));
    }
    let mut peers = Vec::with_capacity(origins.len());
    for (origin, (seed, host, carries_relay)) in origins.iter().zip(seed_meta) {
        let peer_id = origin.peer_id;
        let facts = if seed {
            KeepFacts {
                operator_pinned: network.config().pinned_bootstrap_peers.contains(&peer_id.0),
                relay_host: relay_hosts.contains(&peer_id),
                relay_session: carries_relay,
                host_has_relay_session: host.is_some_and(|h| hosts_with_relay_session.contains(&h)),
                shed_recently: recently_shed
                    .get(&peer_id)
                    .is_some_and(|at| at.elapsed() < SHED_RETRY_INTERVAL),
            }
        } else {
            KeepFacts::default()
        };
        peers.push(LinkedPeer {
            peer_id,
            remote_addr: origin.remote_addr,
            seed,
            host,
            primary_port: seed && seeds.is_primary_port(&peer_id, origin.remote_addr),
            admitted: network.is_peer_admitted(&peer_id).await,
            keep: facts.shedding(),
            reported: facts.reported(),
        });
    }
    peers
}

/// What the shedding loop remembers between checks.
#[derive(Debug, Default)]
struct SeedShedder {
    healthy_since: Option<Instant>,
    recently_shed: HashMap<PeerId, Instant>,
    /// When a host first presented a duplicate pair with an unadmitted `:443`,
    /// bounding `waiting_for_primary` to [`SHED_DUPLICATE_PRIMARY_WAIT`].
    primary_wait_since: HashMap<SeedHost, Instant>,
    /// Peers shed as same-host duplicates, keyed by host so their shed blocks
    /// clear immediately if that host's surviving link dies.
    duplicate_shed_by_host: HashMap<SeedHost, Vec<PeerId>>,
    /// Peers shed by normal healthy shedding, unblocked when non-seed peers
    /// drop below [`SHED_MIN_NON_SEED_PEERS`] without disturbing duplicate-host
    /// blocks on hosts that still hold a live seed link.
    healthy_shed_peers: HashSet<PeerId>,
    /// Hosts intentionally shed down to zero links by normal healthy shedding.
    normal_shed_hosts: HashSet<SeedHost>,
}

impl SeedShedder {
    /// Compute the hosts currently inside their bounded
    /// [`SHED_DUPLICATE_PRIMARY_WAIT`] grace period for an unadmitted `:443`.
    fn primary_waiting_hosts(&mut self, peers: &[LinkedPeer]) -> HashSet<SeedHost> {
        let now = Instant::now();
        let mut counts: HashMap<SeedHost, (usize, bool)> = HashMap::new();
        for peer in peers.iter().filter(|p| p.seed) {
            let Some(host) = peer.host else {
                continue;
            };
            let entry = counts.entry(host).or_insert((0, false));
            entry.0 += 1;
            if peer.primary_port && !peer.admitted {
                entry.1 = true;
            }
        }
        let active: HashSet<SeedHost> = counts
            .into_iter()
            .filter_map(|(host, (count, has_unadmitted_primary))| {
                (count >= 2 && has_unadmitted_primary).then_some(host)
            })
            .collect();
        self.primary_wait_since
            .retain(|host, _| active.contains(host));

        let mut waiting = HashSet::new();
        for host in active {
            let since = *self.primary_wait_since.entry(host).or_insert(now);
            if now.saturating_duration_since(since) < SHED_DUPLICATE_PRIMARY_WAIT {
                waiting.insert(host);
            }
        }
        waiting
    }

    /// Close at most one unneeded seed link, and record the links left open.
    async fn check(
        &mut self,
        network: &NetworkNode,
        seeds: &SeedIndex,
        pins: &[SeedPeerPin],
        stop: &CancellationToken,
    ) {
        let peers = linked_peers(network, seeds, pins, &self.recently_shed).await;
        let shed = self.shed_one(network, seeds, &peers, stop).await;
        let open: Vec<LinkedPeer> = peers
            .into_iter()
            .filter(|p| Some(p.peer_id) != shed)
            .collect();
        for peer in &open {
            if let Some(host) = peer.host {
                self.normal_shed_hosts.remove(&host);
            }
            network.unblock_reconnected_seed(&peer.peer_id).await;
        }
        network.record_seed_links(snapshot(&open, None));
    }

    /// Close the seed link [`seed_link_to_shed_with_wait`] picks, if any; returns it.
    async fn shed_one(
        &mut self,
        network: &NetworkNode,
        seeds: &SeedIndex,
        peers: &[LinkedPeer],
        stop: &CancellationToken,
    ) -> Option<PeerId> {
        let now = Instant::now();
        let non_seed_peers = admitted_non_seed_peers(peers);
        let was_healthy = self.healthy_since.is_some();
        if non_seed_peers < SHED_MIN_NON_SEED_PEERS {
            self.healthy_since = None;
        }
        if connected_seeds(peers) == 0 {
            network.clear_shed_seed_links().await;
            for shed_peers in self.duplicate_shed_by_host.drain().map(|(_, ids)| ids) {
                for shed_peer in shed_peers {
                    self.recently_shed.remove(&shed_peer);
                }
            }
            self.healthy_shed_peers.clear();
            self.normal_shed_hosts.clear();
        } else {
            if was_healthy && non_seed_peers < SHED_MIN_NON_SEED_PEERS {
                for shed_peer in self.healthy_shed_peers.drain() {
                    network.clear_shed_seed_link(&shed_peer).await;
                }
                self.normal_shed_hosts.clear();
            }
            // If a host whose duplicate `:5483` was shed later loses its
            // surviving `:443` link (without us having intentionally shed that
            // whole host while healthy), unblock its duplicate fallback at once.
            let connected_hosts: HashSet<SeedHost> = peers
                .iter()
                .filter(|p| p.seed)
                .filter_map(|p| p.host)
                .collect();
            let lost_hosts: Vec<SeedHost> = self
                .duplicate_shed_by_host
                .keys()
                .copied()
                .filter(|host| {
                    !connected_hosts.contains(host) && !self.normal_shed_hosts.contains(host)
                })
                .collect();
            for host in lost_hosts {
                if let Some(shed_peers) = self.duplicate_shed_by_host.remove(&host) {
                    for shed_peer in shed_peers {
                        self.recently_shed.remove(&shed_peer);
                        network.clear_shed_seed_link(&shed_peer).await;
                    }
                }
            }
        }
        for (peer, reason) in peers
            .iter()
            .filter_map(|p| p.keep.and(p.reported).map(|reason| (p, reason)))
        {
            tracing::debug!(
                target: "x0x::connect",
                peer_id_prefix = %crate::network::hex_prefix(&peer.peer_id.0, 4),
                reason = reason.as_str(),
                "keeping a bootstrap seed link"
            );
        }
        let healthy_for = if non_seed_peers >= SHED_MIN_NON_SEED_PEERS {
            now.saturating_duration_since(*self.healthy_since.get_or_insert(now))
        } else {
            Duration::ZERO
        };
        let waiting_hosts = self.primary_waiting_hosts(peers);
        let (peer, kind) = seed_link_to_shed_with_wait(peers, healthy_for, &waiting_hosts)?;
        let peer_id = peer.peer_id;
        let peer_host = peer.host;
        if stop.is_cancelled() {
            return None;
        }
        let addrs = seeds.addrs_of(&peer_id, peer.remote_addr);
        match network.shed_seed_link(&peer_id, &addrs).await {
            Ok(()) => {
                self.recently_shed.insert(peer_id, now);
                match kind {
                    ShedKind::Duplicate(host) => {
                        self.healthy_shed_peers.remove(&peer_id);
                        let entry = self.duplicate_shed_by_host.entry(host).or_default();
                        if !entry.contains(&peer_id) {
                            entry.push(peer_id);
                        }
                    }
                    ShedKind::Healthy => {
                        self.healthy_shed_peers.insert(peer_id);
                        if let Some(host) = peer_host {
                            if let Some(entry) = self.duplicate_shed_by_host.get_mut(&host) {
                                entry.retain(|id| *id != peer_id);
                                if entry.is_empty() {
                                    self.duplicate_shed_by_host.remove(&host);
                                }
                            }
                            let host_still_connected = peers
                                .iter()
                                .any(|p| p.seed && p.peer_id != peer_id && p.host == Some(host));
                            if !host_still_connected {
                                self.normal_shed_hosts.insert(host);
                            }
                        }
                    }
                }
                tracing::info!(
                    target: "x0x::connect",
                    peer_id_prefix = %crate::network::hex_prefix(&peer_id.0, 4),
                    non_seed_peers,
                    "closed a bootstrap seed link this node no longer needs (issue #2892)"
                );
                Some(peer_id)
            }
            Err(e) => {
                tracing::debug!(
                    target: "x0x::connect",
                    peer_id_prefix = %crate::network::hex_prefix(&peer_id.0, 4),
                    error = %e,
                    "could not close a bootstrap seed link"
                );
                None
            }
        }
    }
}

/// Refresh the snapshot of a node that keeps all its seed links.
async fn record_kept_seed_links(network: &NetworkNode, seeds: &SeedIndex, reason: &'static str) {
    let origins = network.connected_peer_origins().await;
    let mut peers = Vec::with_capacity(origins.len());
    for origin in &origins {
        let seed = seeds.is_seed_origin(origin);
        peers.push(LinkedPeer {
            peer_id: origin.peer_id,
            remote_addr: origin.remote_addr,
            seed,
            host: seed.then(|| seeds.host_of(&origin.peer_id, origin.remote_addr)),
            primary_port: seed && seeds.is_primary_port(&origin.peer_id, origin.remote_addr),
            admitted: network.is_peer_admitted(&origin.peer_id).await,
            keep: None,
            reported: None,
        });
    }
    network.record_seed_links(snapshot(&peers, Some(reason)));
}

/// Close unneeded bootstrap seed links while the node is healthy, one per
/// check. Reads local state only; it sends nothing until it closes a link.
/// A seed closes nothing and only records its seed links.
pub(crate) async fn run_seed_shedding_loop(network: Arc<NetworkNode>, stop: CancellationToken) {
    let pins = crate::network::dial_pin_table();
    let seeds = SeedIndex::new(&network.config().bootstrap_nodes, pins);
    if seeds.addrs.is_empty() {
        return;
    }
    let kept_all = keeps_seed_links(&network, &seeds).await;
    if let Some(reason) = kept_all {
        tracing::info!(
            target: "x0x::connect",
            reason,
            "this node is a bootstrap seed and keeps all its seed links"
        );
    }
    let mut interval = tokio::time::interval(SHED_CHECK_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut shedder = SeedShedder::default();
    loop {
        tokio::select! {
            biased;
            () = stop.cancelled() => return,
            _ = interval.tick() => {}
        }
        match kept_all {
            Some(reason) => record_kept_seed_links(&network, &seeds, reason).await,
            None => shedder.check(&network, &seeds, pins, &stop).await,
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    const SEED_443: [u8; 32] = [0x11; 32];
    const SEED_5483: [u8; 32] = [0x22; 32];
    const PINS: &[SeedPeerPin] = &[
        SeedPeerPin {
            addr: "203.0.113.10:443",
            expected_peer_ids: &[&SEED_443],
        },
        SeedPeerPin {
            addr: "[2001:db8::10]:443",
            expected_peer_ids: &[&SEED_443],
        },
        SeedPeerPin {
            addr: "203.0.113.10:5483",
            expected_peer_ids: &[&SEED_5483],
        },
    ];

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn peer(n: u8) -> PeerId {
        PeerId([n; 32])
    }

    fn linked(n: u8, seed: bool) -> LinkedPeer {
        LinkedPeer {
            peer_id: peer(n),
            remote_addr: None,
            seed,
            host: seed.then(|| SeedHost::Peer(peer(n))),
            primary_port: false,
            admitted: true,
            keep: None,
            reported: None,
        }
    }

    fn origin(id: PeerId, addr: &str, direct: bool) -> PeerOrigin {
        PeerOrigin {
            peer_id: id,
            remote_addr: Some(sa(addr)),
            direct,
        }
    }

    fn shed_pick(peers: &[LinkedPeer], held: Duration) -> Option<PeerId> {
        seed_link_to_shed(peers, held).map(|p| p.peer_id)
    }

    #[test]
    fn seed_index_matches_both_seed_ports_and_mapped_forms() {
        let index = SeedIndex::new(&[sa("203.0.113.10:443")], PINS);
        assert!(index.is_seed_addr(sa("203.0.113.10:443")));
        assert!(index.is_seed_addr(sa("203.0.113.10:5483")));
        assert!(index.is_seed_addr(sa("[::ffff:203.0.113.10]:5483")));
        assert!(
            !index.is_seed_addr(sa("203.0.113.10:40001")),
            "a relay port on a seed IP names the relayed peer"
        );
        assert!(!index.is_seed_addr(sa("198.51.100.7:5483")));
    }

    #[test]
    fn custom_port_seeds_match_exactly() {
        let index = SeedIndex::new(&[sa("127.0.0.1:41000")], &[]);
        assert!(index.is_seed_addr(sa("127.0.0.1:41000")));
        assert!(!index.is_seed_addr(sa("127.0.0.1:41001")));
    }

    #[test]
    fn seed_rows_are_recognised_by_identity_or_address() {
        let index = SeedIndex::new(&[sa("203.0.113.10:443")], PINS);
        let is_row = |id: PeerId, addrs: &[SocketAddr]| index.is_seed_row(&id, addrs);

        assert!(is_row(PeerId(SEED_443), &[sa("10.0.0.5:9000")]));
        assert!(is_row(PeerId(SEED_5483), &[sa("10.0.0.5:9000")]));
        assert!(is_row(PeerId(SEED_443), &[sa("203.0.113.10:443")]));
        assert!(!is_row(peer(9), &[sa("198.51.100.7:5483")]));
        assert!(!is_row(peer(9), &[sa("203.0.113.10:40001")]));
        assert!(
            !is_row(peer(9), &[sa("203.0.113.10:443"), sa("198.51.100.7:5483")]),
            "a pin-mismatched seed address must not turn a peer into a seed"
        );
    }

    #[test]
    fn unpinned_seed_row_is_recognised_by_its_address() {
        let index = SeedIndex::new(&[sa("192.0.2.1:5483")], PINS);
        assert!(index.is_seed_row(&peer(9), &[sa("192.0.2.1:5483")]));
        assert!(index.is_seed_row(&peer(9), &[sa("192.0.2.1:443")]));
    }

    #[test]
    fn a_seed_is_blocked_at_every_address_of_its_listener_only() {
        let index = SeedIndex::new(
            &[
                sa("203.0.113.10:443"),
                sa("[2001:db8::10]:443"),
                sa("203.0.113.10:5483"),
            ],
            PINS,
        );
        assert_eq!(
            index.addrs_of(&PeerId(SEED_443), Some(sa("[::ffff:203.0.113.10]:443"))),
            vec![sa("203.0.113.10:443"), sa("[2001:db8::10]:443")]
        );
        assert_eq!(
            index.addrs_of(&PeerId(SEED_5483), None),
            vec![sa("203.0.113.10:5483")]
        );
        assert!(
            index
                .addrs_of(&peer(9), Some(sa("203.0.113.10:40001")))
                .is_empty(),
            "a relay port on a seed IP is not the seed"
        );

        let custom = SeedIndex::new(&[sa("127.0.0.1:41000")], &[]);
        assert_eq!(
            custom.addrs_of(&peer(9), Some(sa("127.0.0.1:41000"))),
            vec![sa("127.0.0.1:41000")]
        );
    }

    #[test]
    fn dial_units_keep_443_first_and_dual_stack_pairs_together() {
        let addrs = [
            sa("203.0.113.10:5483"),
            sa("203.0.113.10:443"),
            sa("192.0.2.1:443"),
            sa("[2001:db8::10]:443"),
            sa("198.51.100.7:5483"),
        ];
        let units = seed_dial_units(&addrs, PINS);
        assert_eq!(units.len(), 3);
        assert!(units.iter().take(2).all(is_443));
        assert!(units.contains(&vec![
            sa("203.0.113.10:443"),
            sa("[2001:db8::10]:443"),
            sa("203.0.113.10:5483"),
        ]));
        assert!(units.contains(&vec![sa("192.0.2.1:443")]));
        assert_eq!(units[2], vec![sa("198.51.100.7:5483")]);
    }

    #[test]
    fn seed_dial_units_deduplicates_443_and_5483_per_ip_and_preserves_fallback() {
        let addrs = [
            sa("203.0.113.10:5483"),
            sa("203.0.113.10:443"),
            sa("[::ffff:203.0.113.10]:443"),
            sa("198.51.100.20:443"),
            sa("198.51.100.20:5483"),
            sa("[2001:db8::20]:5483"),
            sa("[2001:db8::20]:443"),
        ];
        let units = seed_dial_units(&addrs, &[]);
        assert_eq!(units.len(), 3, "one unit per distinct host IP");
        assert!(units.contains(&vec![sa("203.0.113.10:443"), sa("203.0.113.10:5483")]));
        assert!(units.contains(&vec![sa("198.51.100.20:443"), sa("198.51.100.20:5483"),]));
        assert!(units.contains(&vec![sa("[2001:db8::20]:443"), sa("[2001:db8::20]:5483"),]));

        let custom = [sa("127.0.0.1:41000"), sa("127.0.0.1:41001")];
        let custom_units = seed_dial_units(&custom, &[]);
        assert_eq!(
            custom_units.len(),
            2,
            "custom non-seed ports on loopback stay distinct"
        );
    }

    #[test]
    fn default_bootstrap_peers_collapse_to_one_unit_per_physical_host() {
        let addrs: Vec<SocketAddr> = crate::network::DEFAULT_BOOTSTRAP_PEERS
            .iter()
            .map(|s| sa(s))
            .collect();
        let units = seed_dial_units(&addrs, crate::network::SEED_PEER_ID_PINS);
        assert_eq!(units.len(), 4, "16 default seed rows span 4 physical hosts");
        for unit in &units {
            assert_eq!(
                unit.len(),
                4,
                "each host unit carries dual-stack :443 then dual-stack :5483 fallback"
            );
            assert!(unit[..2].iter().all(|a| a.port() == 443));
            assert!(unit[2..].iter().all(|a| a.port() == 5483));
            assert!(unit[..2].iter().any(SocketAddr::is_ipv4));
            assert!(unit[..2].iter().any(SocketAddr::is_ipv6));
            assert!(unit[2..].iter().any(SocketAddr::is_ipv4));
            assert!(unit[2..].iter().any(SocketAddr::is_ipv6));
        }
    }

    #[test]
    fn same_seed_host_handles_ports_mapped_v4_dual_stack_and_custom_ports() {
        let index = SeedIndex::new(
            &[
                sa("203.0.113.10:443"),
                sa("203.0.113.10:5483"),
                sa("198.51.100.20:443"),
                sa("127.0.0.1:41000"),
                sa("127.0.0.1:41001"),
            ],
            PINS,
        );
        assert!(index.same_seed_host(sa("203.0.113.10:443"), sa("203.0.113.10:5483")));
        assert!(index.same_seed_host(sa("[::ffff:203.0.113.10]:443"), sa("203.0.113.10:5483")));
        assert!(index.same_seed_host(sa("203.0.113.10:443"), sa("[2001:db8::10]:5483")));
        assert!(index.same_seed_listener(sa("203.0.113.10:443"), sa("[2001:db8::10]:443")));
        assert!(!index.same_seed_listener(sa("203.0.113.10:443"), sa("203.0.113.10:5483")));
        assert!(!index.same_seed_host(sa("203.0.113.10:443"), sa("198.51.100.20:443")));
        assert!(!index.same_seed_host(sa("127.0.0.1:41000"), sa("127.0.0.1:41001")));
        assert!(!index.same_seed_host(sa("127.0.0.1:443"), sa("127.0.0.1:41000")));
        assert!(
            !index.same_seed_host(sa("198.51.100.99:443"), sa("198.51.100.99:5483")),
            "unrelated non-seed peers sharing an IP on ports 443 and 5483 must not collapse"
        );
    }

    #[test]
    fn dial_order_is_randomized() {
        let addrs: Vec<SocketAddr> = (1..=8).map(|n| sa(&format!("192.0.2.{n}:443"))).collect();
        let orders: HashSet<Vec<SeedDialUnit>> = (0..64)
            .map(|_| seed_dial_units(&addrs, &[]).into_iter().collect())
            .collect();
        assert!(orders.len() > 1);
    }

    #[test]
    fn batches_are_capped_and_do_not_mix_port_classes() {
        let mut units: VecDeque<SeedDialUnit> = [
            "192.0.2.1:443",
            "192.0.2.2:443",
            "192.0.2.3:443",
            "192.0.2.1:5483",
        ]
        .iter()
        .map(|s| vec![sa(s)])
        .collect();
        assert_eq!(next_seed_batch(&mut units, 3).len(), 2);
        assert_eq!(
            next_seed_batch(&mut units, 2),
            vec![vec![sa("192.0.2.3:443")]]
        );
        assert_eq!(next_seed_batch(&mut units, 1).len(), 1);
        assert!(next_seed_batch(&mut units, 3).is_empty());
    }

    #[test]
    fn batch_never_exceeds_the_peers_still_needed() {
        let mut units: VecDeque<SeedDialUnit> =
            [vec![sa("192.0.2.1:443")], vec![sa("192.0.2.2:443")]].into();
        assert_eq!(next_seed_batch(&mut units, 1).len(), 1);
        assert_eq!(units.len(), 1);
        assert!(next_seed_batch(&mut units, 0).is_empty());
    }

    #[test]
    fn shedding_needs_enough_non_seed_peers_for_the_whole_window() {
        let mut peers: Vec<LinkedPeer> = (1..=6).map(|n| linked(n, false)).collect();
        peers.push(linked(100, true));
        peers.push(linked(101, true));

        assert_eq!(shed_pick(&peers, SHED_STABILITY_WINDOW), Some(peer(100)));
        assert_eq!(
            shed_pick(&peers, SHED_STABILITY_WINDOW - Duration::from_millis(1)),
            None
        );

        peers[0].admitted = false;
        assert_eq!(
            shed_pick(&peers, SHED_STABILITY_WINDOW),
            None,
            "an unadmitted peer does not count"
        );
    }

    #[test]
    fn never_sheds_the_last_seed_link() {
        let mut peers: Vec<LinkedPeer> = (1..=10).map(|n| linked(n, false)).collect();
        peers.push(linked(100, true));
        assert_eq!(
            shed_pick(&peers, SHED_STABILITY_WINDOW),
            None,
            "must keep at least one seed link to prevent islands and keep Tier 1 hints"
        );
    }

    #[test]
    fn seeds_do_not_count_toward_the_threshold() {
        let mut peers: Vec<LinkedPeer> = (1..=5).map(|n| linked(n, false)).collect();
        peers.extend((100..=107).map(|n| linked(n, true)));
        assert_eq!(shed_pick(&peers, SHED_STABILITY_WINDOW), None);
    }

    #[test]
    fn kept_seeds_and_empty_peer_lists_are_not_shed() {
        let held = SHED_STABILITY_WINDOW;
        assert_eq!(shed_pick(&[], held), None);

        let mut peers: Vec<LinkedPeer> = (1..=6).map(|n| linked(n, false)).collect();
        assert_eq!(shed_pick(&peers, held), None, "no seed link");

        peers.push(LinkedPeer {
            keep: Some(KeepReason::RelaySession),
            ..linked(100, true)
        });
        assert_eq!(shed_pick(&peers, held), None);
        peers.push(linked(101, true));
        assert_eq!(shed_pick(&peers, held), Some(peer(101)));
    }

    #[test]
    fn relay_host_is_found_across_address_families() {
        let relay: IpAddr = "203.0.113.10".parse().unwrap();
        let peers = [
            origin(PeerId(SEED_443), "[2001:db8::10]:443", true),
            origin(peer(9), "198.51.100.7:5483", true),
            origin(peer(8), "203.0.113.10:40001", false),
        ];
        assert_eq!(
            relay_hosts(relay, &peers, PINS),
            HashSet::from([PeerId(SEED_443)])
        );
    }

    #[test]
    fn unidentified_relay_host_keeps_no_link() {
        let relay: IpAddr = "192.0.2.77".parse().unwrap();
        let peers = [
            origin(PeerId(SEED_443), "203.0.113.10:443", true),
            origin(PeerId(SEED_5483), "203.0.113.10:5483", true),
            origin(peer(9), "198.51.100.7:5483", true),
        ];
        assert!(relay_hosts(relay, &peers, PINS).is_empty());
    }

    fn loopback_config(bootstrap_nodes: Vec<SocketAddr>) -> crate::network::NetworkConfig {
        crate::network::NetworkConfig {
            bind_addr: Some(sa("127.0.0.1:0")),
            bootstrap_nodes,
            port_mapping_enabled: false,
            mdns_enabled: false,
            ..crate::network::NetworkConfig::default()
        }
    }

    async fn loopback_nodes(count: usize) -> Vec<(NetworkNode, SocketAddr)> {
        let mut nodes = Vec::new();
        for _ in 0..count {
            let node = NetworkNode::new(loopback_config(Vec::new()), None, None)
                .await
                .unwrap();
            let port = node.bound_addr().await.unwrap().port();
            nodes.push((node, SocketAddr::from(([127, 0, 0, 1], port))));
        }
        nodes
    }

    async fn connected(network: &NetworkNode, nodes: &[(NetworkNode, SocketAddr)]) -> Vec<PeerId> {
        let mut ids = Vec::new();
        for (node, _) in nodes {
            if network.is_connected(&node.peer_id()).await {
                ids.push(node.peer_id());
            }
        }
        ids
    }

    #[tokio::test]
    async fn full_node_sheds_to_one_seed_and_forgets_shed_links_when_it_drops() {
        let seed_nodes = loopback_nodes(3).await;
        let others = loopback_nodes(SHED_MIN_NON_SEED_PEERS).await;
        let seed_addrs: Vec<SocketAddr> = seed_nodes.iter().map(|(_, addr)| *addr).collect();
        let seeds = SeedIndex::new(&seed_addrs, &[]);
        let dir = tempfile::tempdir().unwrap();
        let agent = crate::Agent::builder()
            .with_network_config(loopback_config(seed_addrs))
            .with_gossip_config(crate::gossip::GossipConfig {
                relay: true,
                ..crate::gossip::GossipConfig::default()
            })
            .with_machine_key(dir.path().join("machine.key"))
            .with_agent_key_path(dir.path().join("agent.key"))
            .with_peer_cache_dir(dir.path().join("peers"))
            .build()
            .await
            .unwrap();
        assert_eq!(
            agent
                .gossip_runtime
                .as_ref()
                .unwrap()
                .config()
                .resolved_participation(),
            crate::gossip::ParticipationMode::Full
        );
        let network = agent.network().unwrap().clone();
        assert_eq!(keeps_seed_links(&network, &seeds).await, None);
        for (_, addr) in seed_nodes.iter().chain(&others) {
            network.connect_addr(*addr).await.unwrap();
        }

        let stop = CancellationToken::new();
        let mut shedder = SeedShedder::default();
        shedder.check(&network, &seeds, &[], &stop).await;
        assert_eq!(connected(&network, &seed_nodes).await.len(), 3);

        shedder.healthy_since = Instant::now().checked_sub(SHED_STABILITY_WINDOW);
        assert!(shedder.healthy_since.is_some());
        for left in [2, 1, 1] {
            shedder.check(&network, &seeds, &[], &stop).await;
            assert_eq!(connected(&network, &seed_nodes).await.len(), left);
        }
        assert_eq!(connected(&network, &others).await.len(), others.len());
        let shed: Vec<PeerId> = shedder.recently_shed.keys().copied().collect();
        assert_eq!(shed.len(), 2);
        assert!(shed.iter().all(|id| network.is_seed_link_shed(id.0)));

        let last = connected(&network, &seed_nodes).await[0];
        let shed_addrs: Vec<SocketAddr> = seed_nodes
            .iter()
            .filter(|(node, _)| shed.contains(&node.peer_id()))
            .map(|(_, addr)| *addr)
            .collect();
        assert_eq!(shed_addrs.len(), 2);
        for (node, addr) in &seed_nodes {
            assert_eq!(
                network.is_bootstrap_addr_blocked(*addr).await,
                node.peer_id() != last,
                "ant-quic must not pick a shed seed as a coordinator or relay"
            );
        }
        let seen = network.seed_links().unwrap();
        assert_eq!(seen.connected_seeds, 1);
        assert_eq!(seen.non_seed_peers, others.len());
        assert_eq!(
            seen.seeds,
            vec![SeedLinkState {
                peer_id: hex::encode(last.0),
                keep_reason: Some("last_seed_link"),
            }]
        );
        for (node, _) in &seed_nodes {
            if node.peer_id() == last {
                let _ = node.shutdown().await;
            }
        }
        tokio::time::timeout(Duration::from_secs(30), async {
            while network.is_connected(&last).await {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
        shedder.check(&network, &seeds, &[], &stop).await;
        assert_eq!(connected(&network, &others).await.len(), others.len());
        assert!(shed.iter().all(|id| !network.is_seed_link_shed(id.0)));
        for addr in shed_addrs {
            assert!(!network.is_bootstrap_addr_blocked(addr).await);
        }

        let _ = agent.shutdown().await;
        for (node, _) in seed_nodes.iter().chain(&others) {
            let _ = node.shutdown().await;
        }
    }

    #[tokio::test]
    async fn a_reconnected_shed_seed_is_unblocked_and_can_be_the_last_seed_link() {
        let seed_nodes = loopback_nodes(2).await;
        let others = loopback_nodes(SHED_MIN_NON_SEED_PEERS).await;
        let seed_addrs: Vec<SocketAddr> = seed_nodes.iter().map(|(_, addr)| *addr).collect();
        let seeds = SeedIndex::new(&seed_addrs, &[]);
        let nodes = loopback_nodes(1).await;
        let network = &nodes[0].0;
        for (_, addr) in seed_nodes.iter().chain(&others) {
            network.connect_addr(*addr).await.unwrap();
        }

        let stop = CancellationToken::new();
        let mut shedder = SeedShedder {
            healthy_since: Instant::now().checked_sub(SHED_STABILITY_WINDOW),
            ..SeedShedder::default()
        };
        assert!(shedder.healthy_since.is_some());
        shedder.check(network, &seeds, &[], &stop).await;
        let shed: Vec<PeerId> = shedder.recently_shed.keys().copied().collect();
        assert_eq!(shed.len(), 1);
        let shed_id = shed[0];
        let (shed_addr, kept_addr) = if seed_nodes[0].0.peer_id() == shed_id {
            (seed_addrs[0], seed_addrs[1])
        } else {
            (seed_addrs[1], seed_addrs[0])
        };
        assert!(network.is_bootstrap_addr_blocked(shed_addr).await);
        assert!(!network.is_bootstrap_addr_blocked(kept_addr).await);

        assert_eq!(network.connect_addr(shed_addr).await.unwrap(), shed_id);
        shedder.check(network, &seeds, &[], &stop).await;

        assert!(network.is_connected(&shed_id).await);
        assert_eq!(connected(network, &seed_nodes).await, vec![shed_id]);
        assert!(
            network.is_seed_link_shed(shed_id.0),
            "background redials of the shed seed stay off"
        );
        assert!(
            !network.is_bootstrap_addr_blocked(shed_addr).await,
            "a reconnected shed seed must be usable as a coordinator"
        );
        assert!(network.is_bootstrap_addr_blocked(kept_addr).await);
        let seen = network.seed_links().unwrap();
        assert_eq!(seen.connected_seeds, 1);
        assert_eq!(
            seen.seeds,
            vec![SeedLinkState {
                peer_id: hex::encode(shed_id.0),
                keep_reason: Some("shed_recently"),
            }]
        );

        for (node, _) in nodes.iter().chain(&seed_nodes).chain(&others) {
            let _ = node.shutdown().await;
        }
    }

    #[tokio::test]
    async fn a_node_on_a_seed_address_keeps_its_seed_links() {
        let nodes = loopback_nodes(1).await;
        let (node, addr) = &nodes[0];
        let seeds = SeedIndex::new(&[*addr], &[]);
        assert_eq!(
            keeps_seed_links(node, &seeds).await,
            Some("listens_on_seed_address")
        );
        record_kept_seed_links(node, &seeds, "listens_on_seed_address").await;
        let seen = node.seed_links().unwrap();
        assert_eq!(seen.kept_all_reason, Some("listens_on_seed_address"));
        assert_eq!(seen.connected_seeds, 0);
        let _ = node.shutdown().await;
    }

    #[test]
    fn seed_links_snapshot_says_why_each_seed_link_stays_open() {
        let mut peers: Vec<LinkedPeer> = (1..=6).map(|n| linked(n, false)).collect();
        peers[0].admitted = false;
        peers.push(LinkedPeer {
            keep: Some(KeepReason::ShedRecently),
            reported: Some(KeepReason::ShedRecently),
            ..linked(100, true)
        });
        peers.push(linked(101, true));

        let seen = snapshot(&peers, None);
        assert_eq!(seen.connected_seeds, 2);
        assert_eq!(seen.non_seed_peers, 5);
        assert_eq!(seen.kept_all_reason, None);
        assert_eq!(
            seen.seeds,
            vec![
                SeedLinkState {
                    peer_id: hex::encode([100; 32]),
                    keep_reason: Some("shed_recently"),
                },
                SeedLinkState {
                    peer_id: hex::encode([101; 32]),
                    keep_reason: None,
                },
            ]
        );
        let json = serde_json::to_value(&seen).unwrap();
        assert_eq!(json["seeds"][0]["keep_reason"], "shed_recently");
        assert!(json["seeds"][1].get("keep_reason").is_none());
        assert!(json.get("kept_all_reason").is_none());

        peers.pop();
        assert_eq!(
            snapshot(&peers, None).seeds[0].keep_reason,
            Some("shed_recently"),
            "a specific reason outranks last_seed_link"
        );
        peers.last_mut().unwrap().reported = None;
        assert_eq!(
            snapshot(&peers, None).seeds[0].keep_reason,
            Some("last_seed_link")
        );

        let kept = snapshot(&peers, Some("compiled_in_seed"));
        assert_eq!(kept.kept_all_reason, Some("compiled_in_seed"));
        assert_eq!(kept.seeds[0].keep_reason, Some("compiled_in_seed"));

        let empty = serde_json::to_value(snapshot(&[], None)).unwrap();
        assert_eq!(
            empty,
            serde_json::json!({"connected_seeds": 0, "non_seed_peers": 0})
        );
    }

    #[test]
    fn a_run_that_dialled_nothing_does_not_continue() {
        let report = |dialled, untried| SeedDialReport {
            dialled,
            untried,
            failed: Vec::new(),
        };
        assert!(report(3, 5).can_continue());
        assert!(!report(0, 5).can_continue());
        assert!(!report(8, 0).can_continue());
    }

    fn seed_linked(
        index: &SeedIndex,
        peer_id: PeerId,
        remote: Option<SocketAddr>,
        keep: Option<KeepReason>,
    ) -> LinkedPeer {
        LinkedPeer {
            peer_id,
            remote_addr: remote,
            seed: true,
            host: Some(index.host_of(&peer_id, remote)),
            primary_port: index.is_primary_port(&peer_id, remote),
            admitted: true,
            keep,
            reported: keep,
        }
    }

    #[test]
    fn status_reports_relay_host_while_shedding_still_drops_the_sibling_link() {
        let index = SeedIndex::new(&[sa("203.0.113.10:443"), sa("203.0.113.10:5483")], PINS);
        let session = KeepFacts {
            relay_host: true,
            relay_session: true,
            host_has_relay_session: true,
            ..KeepFacts::default()
        };
        let sibling = KeepFacts {
            relay_session: false,
            ..session
        };
        let link = |id, addr, facts: KeepFacts| LinkedPeer {
            reported: facts.reported(),
            ..seed_linked(&index, PeerId(id), Some(sa(addr)), facts.shedding())
        };
        let reasons = |peers: &[LinkedPeer]| -> Vec<Option<&'static str>> {
            snapshot(peers, None)
                .seeds
                .iter()
                .map(|s| s.keep_reason)
                .collect()
        };

        // The session is on :5483, so only the suppressed relay-host match can
        // make the preferred :443 link the one that closes.
        let peers = [
            link(SEED_443, "203.0.113.10:443", sibling),
            link(SEED_5483, "203.0.113.10:5483", session),
        ];
        assert_eq!(reasons(&peers), [Some("relay_host"), Some("relay_host")]);
        assert_eq!(shed_pick(&peers, Duration::ZERO), Some(PeerId(SEED_443)));

        // A sibling that came back inside the cooldown survives, and still
        // reports relay_host rather than shed_recently.
        let returned = KeepFacts {
            shed_recently: true,
            ..sibling
        };
        let peers = [
            link(SEED_443, "203.0.113.10:443", returned),
            link(SEED_5483, "203.0.113.10:5483", session),
        ];
        assert_eq!(shed_pick(&peers, Duration::ZERO), None);
        assert_eq!(reasons(&peers), [Some("relay_host"), Some("relay_host")]);

        // Without a session on the host, the relay-host match protects both.
        let host_only = KeepFacts {
            host_has_relay_session: false,
            ..sibling
        };
        let peers = [
            link(SEED_443, "203.0.113.10:443", host_only),
            link(SEED_5483, "203.0.113.10:5483", host_only),
        ];
        assert_eq!(shed_pick(&peers, Duration::ZERO), None);

        let session_only = KeepFacts {
            relay_host: false,
            ..session
        };
        assert_eq!(session_only.reported(), Some(KeepReason::RelaySession));
    }

    #[test]
    fn duplicate_host_ports_are_shed_preferring_primary_port_even_below_non_seed_threshold() {
        let bootstrap = [
            sa("142.93.199.50:443"),
            sa("[2604:a880:400:d1:0:3:7db3:f001]:443"),
            sa("142.93.199.50:5483"),
            sa("[2604:a880:400:d1:0:3:7db3:f001]:5483"),
            sa("147.182.234.192:443"),
            sa("147.182.234.192:5483"),
            sa("152.42.210.67:443"),
            sa("170.64.176.102:443"),
        ];
        let index = SeedIndex::new(&bootstrap, crate::network::SEED_PEER_ID_PINS);
        let nyc_443 = peer(10);
        let nyc_5483 = peer(11);
        let sfo_443 = peer(12);
        let sfo_5483 = peer(13);
        let sgp_443 = peer(14);
        let syd_443 = peer(15);

        // 6 seed connections across 4 physical hosts, with only 3 non-seed peers
        // (< SHED_MIN_NON_SEED_PEERS) and :5483 listed before :443 on NYC.
        let mut peers: Vec<LinkedPeer> = (1..=3).map(|n| linked(n, false)).collect();
        peers.extend([
            seed_linked(
                &index,
                nyc_5483,
                Some(sa("[2604:a880:400:d1:0:3:7db3:f001]:5483")),
                None,
            ),
            seed_linked(&index, nyc_443, Some(sa("142.93.199.50:443")), None),
            seed_linked(&index, sfo_443, Some(sa("147.182.234.192:443")), None),
            seed_linked(&index, sfo_5483, Some(sa("147.182.234.192:5483")), None),
            seed_linked(&index, sgp_443, Some(sa("152.42.210.67:443")), None),
            seed_linked(&index, syd_443, Some(sa("170.64.176.102:443")), None),
        ]);

        // Sheds NYC :5483 even though it was listed first and connected over IPv6.
        assert_eq!(shed_pick(&peers, Duration::ZERO), Some(nyc_5483));
        peers.retain(|p| p.peer_id != nyc_5483);

        // Sheds SFO :5483 next.
        assert_eq!(shed_pick(&peers, Duration::ZERO), Some(sfo_5483));
        peers.retain(|p| p.peer_id != sfo_5483);

        // 4 distinct hosts remain; below SHED_MIN_NON_SEED_PEERS nothing else sheds.
        assert_eq!(connected_seeds(&peers), 4);
        assert_eq!(shed_pick(&peers, Duration::ZERO), None);
    }

    #[test]
    fn duplicate_host_shedding_respects_keep_reasons_and_port_fallback() {
        let index = SeedIndex::new(
            &[
                sa("203.0.113.10:443"),
                sa("203.0.113.10:5483"),
                sa("198.51.100.20:5483"),
            ],
            PINS,
        );
        let p443 = PeerId(SEED_443);
        let p5483 = PeerId(SEED_5483);

        // Active relay session on :5483 keeps :5483 and sheds duplicate :443.
        let peers = vec![
            seed_linked(&index, p443, Some(sa("203.0.113.10:443")), None),
            seed_linked(
                &index,
                p5483,
                Some(sa("203.0.113.10:5483")),
                Some(KeepReason::RelaySession),
            ),
        ];
        assert_eq!(shed_pick(&peers, Duration::ZERO), Some(p443));

        // Recently-shed anti-flap cooldown on :5483 must not drop primary :443.
        let peers = vec![
            seed_linked(&index, p443, Some(sa("203.0.113.10:443")), None),
            seed_linked(
                &index,
                p5483,
                Some(sa("203.0.113.10:5483")),
                Some(KeepReason::ShedRecently),
            ),
        ];
        assert_eq!(shed_pick(&peers, Duration::ZERO), None);

        // When waiting window is active, keep both; when expired (empty
        // waiting_hosts), drop the unadmitted :443 and keep admitted :5483.
        let mut waiting = seed_linked(&index, p443, Some(sa("203.0.113.10:443")), None);
        waiting.admitted = false;
        let peers = vec![
            waiting,
            seed_linked(&index, p5483, Some(sa("203.0.113.10:5483")), None),
        ];
        let waiting_set = HashSet::from([index.host_of(&p443, Some(sa("203.0.113.10:443")))]);
        assert_eq!(
            seed_link_to_shed_with_wait(&peers, Duration::ZERO, &waiting_set),
            None
        );
        assert_eq!(shed_pick(&peers, Duration::ZERO), Some(p443));

        // Port fallback: if :443 is absent, lone :5483 is preserved as last seed.
        let mut peers: Vec<LinkedPeer> = (1..=6).map(|n| linked(n, false)).collect();
        peers.push(seed_linked(
            &index,
            p5483,
            Some(sa("203.0.113.10:5483")),
            None,
        ));
        assert_eq!(shed_pick(&peers, SHED_STABILITY_WINDOW), None);

        // Distinct IPs: healthy shedding drops unadmitted :443 before admitted :5483.
        let mut peers: Vec<LinkedPeer> = (1..=6).map(|n| linked(n, false)).collect();
        let mut unadmitted_443 = seed_linked(&index, p443, Some(sa("203.0.113.10:443")), None);
        unadmitted_443.admitted = false;
        let other_5483 = peer(77);
        peers.push(unadmitted_443);
        peers.push(seed_linked(
            &index,
            other_5483,
            Some(sa("198.51.100.20:5483")),
            None,
        ));
        assert_eq!(
            shed_pick(&peers, SHED_STABILITY_WINDOW),
            Some(p443),
            "normal shedding must drop an unadmitted :443 before an admitted :5483"
        );

        // Distinct IPs: when both are admitted, healthy shedding drops :5483 before :443.
        let mut peers: Vec<LinkedPeer> = (1..=6).map(|n| linked(n, false)).collect();
        peers.push(seed_linked(
            &index,
            p443,
            Some(sa("203.0.113.10:443")),
            None,
        ));
        peers.push(seed_linked(
            &index,
            other_5483,
            Some(sa("198.51.100.20:5483")),
            None,
        ));
        assert_eq!(shed_pick(&peers, SHED_STABILITY_WINDOW), Some(other_5483));
    }

    #[tokio::test(start_paused = true)]
    async fn waiting_for_primary_is_bounded_and_never_drops_admitted_5483_while_waiting() {
        let index = SeedIndex::new(&[sa("203.0.113.10:443"), sa("203.0.113.10:5483")], PINS);
        let p443 = PeerId(SEED_443);
        let p5483 = PeerId(SEED_5483);

        let mut waiting_443 = seed_linked(&index, p443, Some(sa("203.0.113.10:443")), None);
        waiting_443.admitted = false;
        let admitted_5483 = seed_linked(&index, p5483, Some(sa("203.0.113.10:5483")), None);

        // Healthy node (>= 6 non-seed peers for SHED_STABILITY_WINDOW) holding
        // unadmitted :443 and admitted :5483 on the same host.
        let mut peers: Vec<LinkedPeer> = (1..=SHED_MIN_NON_SEED_PEERS as u8)
            .map(|n| linked(n, false))
            .collect();
        peers.push(waiting_443);
        peers.push(admitted_5483);

        let mut shedder = SeedShedder::default();
        let waiting = shedder.primary_waiting_hosts(&peers);
        assert_eq!(
            seed_link_to_shed_with_wait(&peers, SHED_STABILITY_WINDOW, &waiting),
            None,
            "during bounded wait, neither link drops (and normal shedding must not drop admitted :5483)"
        );

        // When both :443 and :5483 are still pending admission, neither drops
        // during the bounded wait.
        let mut pending_5483 = admitted_5483;
        pending_5483.admitted = false;
        let both_pending = vec![waiting_443, pending_5483];
        let waiting_both = shedder.primary_waiting_hosts(&both_pending);
        assert_eq!(
            seed_link_to_shed_with_wait(&both_pending, Duration::ZERO, &waiting_both),
            None
        );

        // Even with a 3rd duplicate on that host during the wait, the extra
        // duplicate is still shed while keeping waiting :443 and admitted :5483.
        let mut peers_with_extra = peers.clone();
        let extra = seed_linked(&index, peer(88), Some(sa("203.0.113.10:5483")), None);
        peers_with_extra.push(extra);
        let waiting_extra = shedder.primary_waiting_hosts(&peers_with_extra);
        assert_eq!(
            seed_link_to_shed_with_wait(&peers_with_extra, Duration::ZERO, &waiting_extra)
                .map(|(p, _)| p.peer_id),
            Some(peer(88))
        );

        // Once SHED_DUPLICATE_PRIMARY_WAIT expires without :443 admitting, the
        // stuck unadmitted :443 is shed and admitted :5483 is kept.
        tokio::time::advance(SHED_DUPLICATE_PRIMARY_WAIT).await;
        let waiting_expired = shedder.primary_waiting_hosts(&peers);
        assert!(waiting_expired.is_empty());
        assert_eq!(
            seed_link_to_shed_with_wait(&peers, Duration::ZERO, &waiting_expired)
                .map(|(p, _)| p.peer_id),
            Some(p443),
            "after wait expires, unadmitted :443 is shed instead of keeping duplicates forever"
        );
    }

    #[tokio::test]
    async fn duplicate_host_shed_unblocks_5483_when_443_dies_below_threshold() {
        let nyc_443 = loopback_nodes(1).await.pop().unwrap();
        let nyc_5483 = loopback_nodes(1).await.pop().unwrap();
        let sfo_443 = loopback_nodes(1).await.pop().unwrap();
        let client = loopback_nodes(1).await.pop().unwrap().0;

        let id_nyc_443: &'static [u8; 32] = Box::leak(Box::new(nyc_443.0.peer_id().0));
        let id_nyc_5483: &'static [u8; 32] = Box::leak(Box::new(nyc_5483.0.peer_id().0));
        let id_sfo_443: &'static [u8; 32] = Box::leak(Box::new(sfo_443.0.peer_id().0));
        let pins: &'static [SeedPeerPin] = Box::leak(Box::new([
            SeedPeerPin {
                addr: "203.0.113.10:443",
                expected_peer_ids: Box::leak(Box::new([id_nyc_443])),
            },
            SeedPeerPin {
                addr: "203.0.113.10:5483",
                expected_peer_ids: Box::leak(Box::new([id_nyc_5483])),
            },
            SeedPeerPin {
                addr: "198.51.100.20:443",
                expected_peer_ids: Box::leak(Box::new([id_sfo_443])),
            },
        ]));
        let seeds = SeedIndex::new(
            &[
                sa("203.0.113.10:443"),
                sa("203.0.113.10:5483"),
                sa("198.51.100.20:443"),
            ],
            pins,
        );

        client.connect_addr(nyc_443.1).await.unwrap();
        client.connect_addr(nyc_5483.1).await.unwrap();
        client.connect_addr(sfo_443.1).await.unwrap();

        let stop = CancellationToken::new();
        let mut shedder = SeedShedder::default();

        // Before check: 3 seed links across 2 hosts, 0 non-seed peers (< 6).
        assert_eq!(client.connected_peers().await.len(), 3);

        // Check 1: sheds duplicate NYC :5483 immediately below SHED_MIN_NON_SEED_PEERS.
        shedder.check(&client, &seeds, pins, &stop).await;
        assert!(client.is_connected(&nyc_443.0.peer_id()).await);
        assert!(!client.is_connected(&nyc_5483.0.peer_id()).await);
        assert!(client.is_connected(&sfo_443.0.peer_id()).await);
        assert!(client.is_seed_link_shed(nyc_5483.0.peer_id().0));
        assert!(
            client
                .is_bootstrap_addr_blocked(sa("203.0.113.10:5483"))
                .await
        );
        assert!(
            !client
                .is_bootstrap_addr_blocked(sa("203.0.113.10:443"))
                .await
        );

        // Check 2 (still unhealthy): NYC :5483 remains blocked while NYC :443 is alive.
        shedder.check(&client, &seeds, pins, &stop).await;
        assert!(client.is_seed_link_shed(nyc_5483.0.peer_id().0));
        assert!(
            client
                .is_bootstrap_addr_blocked(sa("203.0.113.10:5483"))
                .await
        );

        // NYC :443 dies while SFO :443 remains connected (connected_seeds == 1,
        // node never healthy). Subscribe before shutdown so we wait on the event.
        let mut events = client.subscribe_all_peer_events().await.unwrap();
        let dead_id = nyc_443.0.peer_id();
        let _ = nyc_443.0.shutdown().await;
        tokio::time::timeout(Duration::from_secs(30), async {
            while client.is_connected(&dead_id).await {
                if events.recv().await.is_err() {
                    tokio::task::yield_now().await;
                }
            }
        })
        .await
        .unwrap();

        // Check 3: NYC has no surviving seed link, so NYC :5483's shed block clears.
        shedder.check(&client, &seeds, pins, &stop).await;
        assert!(client.is_connected(&sfo_443.0.peer_id()).await);
        assert!(
            !client.is_seed_link_shed(nyc_5483.0.peer_id().0),
            "shed block for duplicate :5483 must clear when its host's :443 dies"
        );
        assert!(
            !client
                .is_bootstrap_addr_blocked(sa("203.0.113.10:5483"))
                .await,
            "ant-quic bootstrap block for duplicate :5483 must clear when its host's :443 dies"
        );

        let _ = client.shutdown().await;
        let _ = nyc_5483.0.shutdown().await;
        let _ = sfo_443.0.shutdown().await;
    }

    async fn shutdown_and_wait_disconnect(client: &NetworkNode, peer: NetworkNode) {
        let mut events = client.subscribe_all_peer_events().await.unwrap();
        let peer_id = peer.peer_id();
        let _ = peer.shutdown().await;
        tokio::time::timeout(Duration::from_secs(30), async {
            while client.is_connected(&peer_id).await {
                if events.recv().await.is_err() {
                    tokio::task::yield_now().await;
                }
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn brief_non_seed_dip_preserves_duplicate_host_block_while_unblocking_healthy_shed_seeds()
    {
        let nyc_443 = loopback_nodes(1).await.pop().unwrap();
        let nyc_5483 = loopback_nodes(1).await.pop().unwrap();
        let sfo_443 = loopback_nodes(1).await.pop().unwrap();
        let sgp_443 = loopback_nodes(1).await.pop().unwrap();
        let sgp_5483 = loopback_nodes(1).await.pop().unwrap();
        let mut others = loopback_nodes(SHED_MIN_NON_SEED_PEERS + 1).await;
        let extra_peer_2 = others.pop().unwrap();
        let extra_peer_1 = others.pop().unwrap();

        let mut client_cfg = loopback_config(Vec::new());
        // Pin NYC :443 and SFO :443 so healthy shedding deterministically picks SGP :443.
        client_cfg.pinned_bootstrap_peers =
            HashSet::from([nyc_443.0.peer_id().0, sfo_443.0.peer_id().0]);
        let client = NetworkNode::new(client_cfg, None, None).await.unwrap();

        let id_nyc_443: &'static [u8; 32] = Box::leak(Box::new(nyc_443.0.peer_id().0));
        let id_nyc_5483: &'static [u8; 32] = Box::leak(Box::new(nyc_5483.0.peer_id().0));
        let id_sfo_443: &'static [u8; 32] = Box::leak(Box::new(sfo_443.0.peer_id().0));
        let id_sgp_443: &'static [u8; 32] = Box::leak(Box::new(sgp_443.0.peer_id().0));
        let id_sgp_5483: &'static [u8; 32] = Box::leak(Box::new(sgp_5483.0.peer_id().0));
        let pins: &'static [SeedPeerPin] = Box::leak(Box::new([
            SeedPeerPin {
                addr: "203.0.113.10:443",
                expected_peer_ids: Box::leak(Box::new([id_nyc_443])),
            },
            SeedPeerPin {
                addr: "203.0.113.10:5483",
                expected_peer_ids: Box::leak(Box::new([id_nyc_5483])),
            },
            SeedPeerPin {
                addr: "198.51.100.20:443",
                expected_peer_ids: Box::leak(Box::new([id_sfo_443])),
            },
            SeedPeerPin {
                addr: "192.0.2.30:443",
                expected_peer_ids: Box::leak(Box::new([id_sgp_443])),
            },
            SeedPeerPin {
                addr: "192.0.2.30:5483",
                expected_peer_ids: Box::leak(Box::new([id_sgp_5483])),
            },
        ]));
        let seeds = SeedIndex::new(
            &[
                sa("203.0.113.10:443"),
                sa("203.0.113.10:5483"),
                sa("198.51.100.20:443"),
                sa("192.0.2.30:443"),
                sa("192.0.2.30:5483"),
            ],
            pins,
        );

        for (_, addr) in [&nyc_443, &nyc_5483, &sfo_443, &sgp_443, &sgp_5483] {
            client.connect_addr(*addr).await.unwrap();
        }
        // Start with 5 non-seed peers (< SHED_MIN_NON_SEED_PEERS = 6).
        for (_, addr) in &others {
            client.connect_addr(*addr).await.unwrap();
        }

        let stop = CancellationToken::new();
        let mut shedder = SeedShedder::default();

        // Checks 1-2: shed duplicate :5483 on NYC and SGP below non-seed threshold.
        shedder.check(&client, &seeds, pins, &stop).await;
        shedder.check(&client, &seeds, pins, &stop).await;
        assert!(!client.is_connected(&nyc_5483.0.peer_id()).await);
        assert!(!client.is_connected(&sgp_5483.0.peer_id()).await);
        assert!(client.is_seed_link_shed(nyc_5483.0.peer_id().0));
        assert!(client.is_seed_link_shed(sgp_5483.0.peer_id().0));
        assert!(
            client
                .is_bootstrap_addr_blocked(sa("203.0.113.10:5483"))
                .await
        );
        assert!(
            client
                .is_bootstrap_addr_blocked(sa("192.0.2.30:5483"))
                .await
        );

        // Brief >= 6 -> < 6 dip before SHED_STABILITY_WINDOW elapses (no healthy shed).
        client.connect_addr(extra_peer_1.1).await.unwrap();
        shedder.check(&client, &seeds, pins, &stop).await;
        assert!(shedder.healthy_since.is_some());
        shutdown_and_wait_disconnect(&client, extra_peer_1.0).await;

        shedder.check(&client, &seeds, pins, &stop).await;
        assert!(shedder.healthy_since.is_none());
        assert!(
            client.is_seed_link_shed(nyc_5483.0.peer_id().0)
                && client
                    .is_bootstrap_addr_blocked(sa("203.0.113.10:5483"))
                    .await,
            "brief non-seed dip must not unblock duplicate :5483 on live NYC host"
        );
        assert!(
            client.is_seed_link_shed(sgp_5483.0.peer_id().0)
                && client
                    .is_bootstrap_addr_blocked(sa("192.0.2.30:5483"))
                    .await,
            "brief non-seed dip must not unblock duplicate :5483 on live SGP host"
        );

        // Now become stably healthy and healthy-shed SGP :443.
        client.connect_addr(extra_peer_2.1).await.unwrap();
        shedder.check(&client, &seeds, pins, &stop).await;
        shedder.healthy_since = shedder
            .healthy_since
            .and_then(|since| since.checked_sub(SHED_STABILITY_WINDOW));
        assert!(shedder.healthy_since.is_some());

        shedder.check(&client, &seeds, pins, &stop).await;
        assert!(!client.is_connected(&sgp_443.0.peer_id()).await);
        assert!(client.is_seed_link_shed(sgp_443.0.peer_id().0));
        assert!(client.is_bootstrap_addr_blocked(sa("192.0.2.30:443")).await);
        assert!(
            client.is_seed_link_shed(sgp_5483.0.peer_id().0)
                && client
                    .is_bootstrap_addr_blocked(sa("192.0.2.30:5483"))
                    .await,
            "SGP :5483 stays blocked while SGP is intentionally healthy-shed"
        );

        // Dip back below 6 non-seed peers while NYC :443 and SFO :443 remain live:
        // healthy-shed SGP (:443 and prior duplicate :5483) unblocks, while live
        // NYC's duplicate :5483 remains blocked.
        shutdown_and_wait_disconnect(&client, extra_peer_2.0).await;

        shedder.check(&client, &seeds, pins, &stop).await;
        assert!(
            !client.is_seed_link_shed(sgp_443.0.peer_id().0)
                && !client.is_bootstrap_addr_blocked(sa("192.0.2.30:443")).await,
            "healthy-shed SGP :443 must unblock when non-seed peers drop below threshold"
        );
        assert!(
            !client.is_seed_link_shed(sgp_5483.0.peer_id().0)
                && !client
                    .is_bootstrap_addr_blocked(sa("192.0.2.30:5483"))
                    .await,
            "prior duplicate SGP :5483 on disconnected healthy-shed host must also unblock"
        );
        assert!(
            !shedder.recently_shed.contains_key(&sgp_5483.0.peer_id()),
            "unblocked duplicate SGP :5483 must not remain trapped in ShedRecently cooldown"
        );
        assert!(
            client.is_seed_link_shed(nyc_5483.0.peer_id().0)
                && client
                    .is_bootstrap_addr_blocked(sa("203.0.113.10:5483"))
                    .await,
            "live NYC host's duplicate :5483 block must survive unhealthy transition"
        );

        // If NYC :443 later dies while SFO :443 remains connected, NYC :5483 unblocks
        // at once and leaves recently_shed.
        shutdown_and_wait_disconnect(&client, nyc_443.0).await;

        shedder.check(&client, &seeds, pins, &stop).await;
        assert!(
            !client.is_seed_link_shed(nyc_5483.0.peer_id().0)
                && !client
                    .is_bootstrap_addr_blocked(sa("203.0.113.10:5483"))
                    .await,
            "duplicate NYC :5483 must unblock when NYC :443 dies"
        );
        assert!(!shedder.recently_shed.contains_key(&nyc_5483.0.peer_id()));

        let _ = client.shutdown().await;
        let _ = nyc_5483.0.shutdown().await;
        let _ = sfo_443.0.shutdown().await;
        let _ = sgp_443.0.shutdown().await;
        let _ = sgp_5483.0.shutdown().await;
        for (node, _) in others {
            let _ = node.shutdown().await;
        }
    }

    #[test]
    fn seed_evidence_negatives_lock_contention_and_lru_cap_64() {
        const PIN_PEER: [u8; 32] = [0xAA; 32];
        const PIN_TABLE: &[SeedPeerPin] = &[SeedPeerPin {
            addr: "203.0.113.10:5483",
            expected_peer_ids: &[&PIN_PEER],
        }];

        let evidence = SeedEvidence::new(
            &[sa("203.0.113.10:5483"), sa("198.51.100.20:5483")],
            PIN_TABLE,
        );

        // Relay port on a seed IP is not a seed.
        let relay_peer = PeerId([0x10; 32]);
        evidence.note_connected(&relay_peer, sa("198.51.100.20:41234"));
        assert_eq!(evidence.try_is_seen(&relay_peer.0), Ok(false));
        assert!(!evidence.is_seed_row(&relay_peer, &[sa("198.51.100.20:41234")]));

        // Pin mismatch on a pinned seed IP is rejected.
        let impostor = PeerId([0x11; 32]);
        evidence.note_connected(&impostor, sa("203.0.113.10:5483"));
        assert_eq!(evidence.try_is_seen(&impostor.0), Ok(false));
        assert!(!evidence.is_seed_row(&impostor, &[sa("203.0.113.10:5483")]));

        // Matching pinned seed matches even with empty addresses.
        assert!(evidence.is_seed_row(&PeerId(PIN_PEER), &[]));

        // LRU cap 64: insert 64 unpinned seed peers, refresh peer 0, insert peer 64.
        let peer_id = |i: u8| {
            let mut b = [0u8; 32];
            b[0] = i;
            b[31] = 0x5E;
            PeerId(b)
        };
        for i in 0u8..64 {
            evidence.note_connected(&peer_id(i), sa("198.51.100.20:5483"));
        }
        evidence.note_connected(&peer_id(0), sa("198.51.100.20:5483"));
        evidence.note_connected(&peer_id(64), sa("198.51.100.20:5483"));
        assert_eq!(evidence.try_is_seen(&peer_id(0).0), Ok(true));
        assert_eq!(evidence.try_is_seen(&peer_id(1).0), Ok(false));
        assert_eq!(evidence.try_is_seen(&peer_id(64).0), Ok(true));

        // Non-blocking lock check reports Err(()) under contention.
        let _guard = evidence.lock_seen_for_test();
        assert_eq!(evidence.try_is_seen(&peer_id(0).0), Err(()));
    }
}
