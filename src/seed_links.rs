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

use crate::gossip::ParticipationMode;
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
    seed: bool,
    admitted: bool,
    /// Pinned by the operator, carrying a relay session, or shed recently.
    keep: bool,
}

fn admitted_non_seed_peers(peers: &[LinkedPeer]) -> usize {
    peers.iter().filter(|p| p.admitted && !p.seed).count()
}

/// The seed link to close now, if any. `healthy_for` is how long the node has
/// held enough admitted non-seed peers. Always keeps at least one seed link to
/// avoid permanent islands and preserve Tier 1 coordinator hints (#2892).
fn seed_link_to_shed(peers: &[LinkedPeer], healthy_for: Duration) -> Option<PeerId> {
    if healthy_for < SHED_STABILITY_WINDOW
        || admitted_non_seed_peers(peers) < SHED_MIN_NON_SEED_PEERS
        || peers.iter().filter(|p| p.seed).count() <= 1
    {
        return None;
    }
    peers.iter().find(|p| p.seed && !p.keep).map(|p| p.peer_id)
}

/// The connected peers that may host this node's relay address `relay`.
///
/// A dual-stack seed can serve an IPv4 relay address over an IPv6 link, so its
/// pinned identities count too. If no peer matches, any of them may be the
/// relay host.
fn relay_hosts(relay: IpAddr, peers: &[PeerOrigin], pins: &[SeedPeerPin]) -> HashSet<PeerId> {
    let ids_at_relay = pinned_ids(pins, |addr| addr.ip() == relay);
    let hosts: HashSet<PeerId> = peers
        .iter()
        .filter(|peer| {
            ids_at_relay.contains(&peer.peer_id.0)
                || (peer.direct
                    && peer.remote_addr.is_some_and(|addr| {
                        NetworkNode::remote_ip_matches_relay_host(addr.ip(), relay)
                    }))
        })
        .map(|peer| peer.peer_id)
        .collect();
    if hosts.is_empty() {
        peers.iter().map(|peer| peer.peer_id).collect()
    } else {
        hosts
    }
}

/// Seeds and backbone nodes keep their seed links.
async fn keeps_seed_links(
    network: &NetworkNode,
    seeds: &SeedIndex,
    participation: ParticipationMode,
) -> bool {
    if participation == ParticipationMode::Full || network.is_pinned_seed() {
        return true;
    }
    let Some(bound) = network.bound_addr().await else {
        return false;
    };
    seeds.is_seed_addr(bound)
        || crate::collect_local_interface_addrs(bound.port())
            .into_iter()
            .any(|addr| seeds.is_seed_addr(addr))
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
        let keep = seed
            && (network.config().pinned_bootstrap_peers.contains(&peer_id.0)
                || recently_shed
                    .get(&peer_id)
                    .is_some_and(|at| at.elapsed() < SHED_RETRY_INTERVAL)
                || relay_hosts.contains(&peer_id)
                || network.carries_relay_session(&peer_id).await);
        peers.push(LinkedPeer {
            peer_id,
            seed,
            admitted: network.is_peer_admitted(&peer_id).await,
            keep,
        });
    }
    peers
}

/// Close unneeded bootstrap seed links while the node is healthy, one per
/// check. Reads local state only; it sends nothing until it closes a link.
pub(crate) async fn run_seed_shedding_loop(
    network: Arc<NetworkNode>,
    participation: ParticipationMode,
    stop: CancellationToken,
) {
    let pins = crate::network::dial_pin_table();
    let seeds = SeedIndex::new(&network.config().bootstrap_nodes, pins);
    if seeds.addrs.is_empty() || keeps_seed_links(&network, &seeds, participation).await {
        return;
    }
    let mut interval = tokio::time::interval(SHED_CHECK_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut healthy_since: Option<Instant> = None;
    let mut recently_shed: HashMap<PeerId, Instant> = HashMap::new();
    loop {
        tokio::select! {
            biased;
            () = stop.cancelled() => return,
            _ = interval.tick() => {}
        }
        let peers = linked_peers(&network, &seeds, pins, &recently_shed).await;
        let non_seed_peers = admitted_non_seed_peers(&peers);
        if non_seed_peers < SHED_MIN_NON_SEED_PEERS {
            healthy_since = None;
            network.clear_shed_seed_links();
            continue;
        }
        let since = *healthy_since.get_or_insert_with(Instant::now);
        let Some(peer_id) = seed_link_to_shed(&peers, since.elapsed()) else {
            continue;
        };
        if stop.is_cancelled() {
            return;
        }
        match network.shed_seed_link(&peer_id).await {
            Ok(()) => {
                recently_shed.insert(peer_id, Instant::now());
                tracing::info!(
                    target: "x0x::connect",
                    peer_id_prefix = %crate::network::hex_prefix(&peer_id.0, 4),
                    non_seed_peers,
                    "closed a bootstrap seed link this node no longer needs (issue #2892)"
                );
            }
            Err(e) => tracing::debug!(
                target: "x0x::connect",
                peer_id_prefix = %crate::network::hex_prefix(&peer_id.0, 4),
                error = %e,
                "could not close a bootstrap seed link"
            ),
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
            seed,
            admitted: true,
            keep: false,
        }
    }

    fn origin(id: PeerId, addr: &str, direct: bool) -> PeerOrigin {
        PeerOrigin {
            peer_id: id,
            remote_addr: Some(sa(addr)),
            direct,
        }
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

        assert_eq!(
            seed_link_to_shed(&peers, SHED_STABILITY_WINDOW),
            Some(peer(100))
        );
        assert_eq!(
            seed_link_to_shed(&peers, SHED_STABILITY_WINDOW - Duration::from_millis(1)),
            None
        );

        peers[0].admitted = false;
        assert_eq!(
            seed_link_to_shed(&peers, SHED_STABILITY_WINDOW),
            None,
            "an unadmitted peer does not count"
        );
    }

    #[test]
    fn never_sheds_the_last_seed_link() {
        let mut peers: Vec<LinkedPeer> = (1..=10).map(|n| linked(n, false)).collect();
        peers.push(linked(100, true));
        assert_eq!(
            seed_link_to_shed(&peers, SHED_STABILITY_WINDOW),
            None,
            "must keep at least one seed link to prevent islands and keep Tier 1 hints"
        );
    }

    #[test]
    fn seeds_do_not_count_toward_the_threshold() {
        let mut peers: Vec<LinkedPeer> = (1..=5).map(|n| linked(n, false)).collect();
        peers.extend((100..=107).map(|n| linked(n, true)));
        assert_eq!(seed_link_to_shed(&peers, SHED_STABILITY_WINDOW), None);
    }

    #[test]
    fn kept_seeds_and_empty_peer_lists_are_not_shed() {
        let held = SHED_STABILITY_WINDOW;
        assert_eq!(seed_link_to_shed(&[], held), None);

        let mut peers: Vec<LinkedPeer> = (1..=6).map(|n| linked(n, false)).collect();
        assert_eq!(seed_link_to_shed(&peers, held), None, "no seed link");

        peers.push(LinkedPeer {
            keep: true,
            ..linked(100, true)
        });
        assert_eq!(seed_link_to_shed(&peers, held), None);
        peers.push(linked(101, true));
        assert_eq!(seed_link_to_shed(&peers, held), Some(peer(101)));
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
    fn unidentified_relay_host_keeps_every_link() {
        let relay: IpAddr = "192.0.2.77".parse().unwrap();
        let peers = [
            origin(PeerId(SEED_443), "203.0.113.10:443", true),
            origin(peer(9), "198.51.100.7:5483", true),
        ];
        assert_eq!(relay_hosts(relay, &peers, PINS).len(), 2);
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
