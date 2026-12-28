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

/// Seed listeners dialled at the same time.
const SEED_DIAL_BATCH: usize = 2;

/// Admitted non-seed peers a node needs before it closes a seed link.
const SHED_MIN_NON_SEED_PEERS: usize = 6;

/// How long the node must hold [`SHED_MIN_NON_SEED_PEERS`] first.
const SHED_STABILITY_WINDOW: Duration = Duration::from_secs(60);

const SHED_CHECK_INTERVAL: Duration = Duration::from_secs(15);

/// A shed link that comes back (the seed can dial us) stays open this long, so
/// the two ends do not close and redial in a loop.
const SHED_RETRY_INTERVAL: Duration = Duration::from_secs(30 * 60);

/// Recognises the configured bootstrap seeds by address and pinned identity.
#[derive(Debug)]
pub(crate) struct SeedIndex {
    addrs: HashSet<SocketAddr>,
    ips: HashSet<IpAddr>,
    ids: HashSet<[u8; 32]>,
    pins: &'static [SeedPeerPin],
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
        let addrs: HashSet<SocketAddr> = bootstrap_nodes
            .iter()
            .copied()
            .map(normalize_v4_mapped_addr)
            .collect();
        let mut index = Self {
            ips: addrs.iter().map(SocketAddr::ip).collect(),
            addrs,
            ids: HashSet::new(),
            pins,
        };
        index.ids = pinned_ids(pins, |addr| index.is_seed_addr(addr));
        index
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
}

/// One seed listener to dial: its dual-stack addresses, or one unpinned address.
pub(crate) type SeedDialUnit = Vec<SocketAddr>;

/// Random dial order with every `:443` listener before the other ports.
pub(crate) fn seed_dial_units(
    addrs: &[SocketAddr],
    pins: &[SeedPeerPin],
) -> VecDeque<SeedDialUnit> {
    let (port443, other): (Vec<_>, Vec<_>) = addrs.iter().copied().partition(|a| a.port() == 443);
    let mut rng = rand::thread_rng();
    let mut units = VecDeque::new();
    for class in [port443, other] {
        let (mut listeners, unpinned) = crate::Agent::group_bootstrap_addrs_by_pin(&class, pins);
        listeners.extend(unpinned.into_iter().map(|addr| vec![addr]));
        listeners.shuffle(&mut rng);
        units.extend(listeners);
    }
    units
}

/// Take the next batch: at most [`SEED_DIAL_BATCH`] listeners, no more than
/// `needed`, and never `:443` together with another port.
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
    unit.first().is_some_and(|addr| addr.port() == 443)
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
#[derive(Debug, Clone, Copy)]
struct LinkedPeer {
    peer_id: PeerId,
    remote_addr: Option<SocketAddr>,
    seed: bool,
    admitted: bool,
    keep: Option<KeepReason>,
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

/// One connected seed link. Without a `keep_reason`, the link closes once the
/// node has held enough admitted non-seed peers for the stability window.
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
                .or(p.keep.map(KeepReason::as_str))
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

/// The seed link to close now, if any. `healthy_for` is how long the node has
/// held enough admitted non-seed peers. Always keeps at least one seed link to
/// avoid permanent islands and preserve Tier 1 coordinator hints (#2892).
fn seed_link_to_shed(peers: &[LinkedPeer], healthy_for: Duration) -> Option<&LinkedPeer> {
    if healthy_for < SHED_STABILITY_WINDOW
        || admitted_non_seed_peers(peers) < SHED_MIN_NON_SEED_PEERS
        || connected_seeds(peers) <= 1
    {
        return None;
    }
    peers.iter().find(|p| p.seed && p.keep.is_none())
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
    let mut peers = Vec::with_capacity(origins.len());
    for origin in &origins {
        let peer_id = origin.peer_id;
        let seed = seeds.is_seed_origin(origin);
        let keep = if !seed {
            None
        } else if network.config().pinned_bootstrap_peers.contains(&peer_id.0) {
            Some(KeepReason::OperatorPinned)
        } else if relay_hosts.contains(&peer_id) {
            Some(KeepReason::RelayHost)
        } else if network.carries_relay_session(&peer_id).await {
            Some(KeepReason::RelaySession)
        } else if recently_shed
            .get(&peer_id)
            .is_some_and(|at| at.elapsed() < SHED_RETRY_INTERVAL)
        {
            Some(KeepReason::ShedRecently)
        } else {
            None
        };
        peers.push(LinkedPeer {
            peer_id,
            remote_addr: origin.remote_addr,
            seed,
            admitted: network.is_peer_admitted(&peer_id).await,
            keep,
        });
    }
    peers
}

/// What the shedding loop remembers between checks.
#[derive(Debug, Default)]
struct SeedShedder {
    healthy_since: Option<Instant>,
    recently_shed: HashMap<PeerId, Instant>,
}

impl SeedShedder {
    /// Close at most one unneeded seed link, and record the links left open.
    async fn check(
        &mut self,
        network: &NetworkNode,
        seeds: &SeedIndex,
        pins: &[SeedPeerPin],
        stop: &CancellationToken,
    ) {
        let peers = linked_peers(network, seeds, pins, &self.recently_shed).await;
        for peer in &peers {
            network.unblock_reconnected_seed(&peer.peer_id).await;
        }
        let shed = self.shed_one(network, seeds, &peers, stop).await;
        let open: Vec<LinkedPeer> = peers
            .into_iter()
            .filter(|p| Some(p.peer_id) != shed)
            .collect();
        network.record_seed_links(snapshot(&open, None));
    }

    /// Close the seed link [`seed_link_to_shed`] picks, if any; returns it.
    async fn shed_one(
        &mut self,
        network: &NetworkNode,
        seeds: &SeedIndex,
        peers: &[LinkedPeer],
        stop: &CancellationToken,
    ) -> Option<PeerId> {
        let non_seed_peers = admitted_non_seed_peers(peers);
        if connected_seeds(peers) == 0 || non_seed_peers < SHED_MIN_NON_SEED_PEERS {
            network.clear_shed_seed_links().await;
        }
        if non_seed_peers < SHED_MIN_NON_SEED_PEERS {
            self.healthy_since = None;
            return None;
        }
        for (peer, reason) in peers.iter().filter_map(|p| p.keep.map(|keep| (p, keep))) {
            tracing::debug!(
                target: "x0x::connect",
                peer_id_prefix = %crate::network::hex_prefix(&peer.peer_id.0, 4),
                reason = reason.as_str(),
                "keeping a bootstrap seed link"
            );
        }
        let since = *self.healthy_since.get_or_insert_with(Instant::now);
        let peer = seed_link_to_shed(peers, since.elapsed())?;
        let peer_id = peer.peer_id;
        if stop.is_cancelled() {
            return None;
        }
        let addrs = seeds.addrs_of(&peer_id, peer.remote_addr);
        match network.shed_seed_link(&peer_id, &addrs).await {
            Ok(()) => {
                self.recently_shed.insert(peer_id, Instant::now());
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
        peers.push(LinkedPeer {
            peer_id: origin.peer_id,
            remote_addr: origin.remote_addr,
            seed: seeds.is_seed_origin(origin),
            admitted: network.is_peer_admitted(&origin.peer_id).await,
            keep: None,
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
            admitted: true,
            keep: None,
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
        ];
        let units = seed_dial_units(&addrs, PINS);
        assert_eq!(units.len(), 3);
        assert!(units.iter().take(2).flatten().all(|a| a.port() == 443));
        assert!(units.contains(&vec![sa("203.0.113.10:443"), sa("[2001:db8::10]:443")]));
        assert_eq!(units[2], vec![sa("203.0.113.10:5483")]);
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
        peers.last_mut().unwrap().keep = None;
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
}
