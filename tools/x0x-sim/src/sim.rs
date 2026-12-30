//! Simulator state, network model, topology and node lifecycle.
//! Gossip and leaf delivery are in `gossip.rs`; control planes, DMs and the DHT in `control.rs`.

use crate::config::{is_discovery, Config, Faults, Policy};
use crate::dht::Ring;
use crate::engine::{Engine, Event, Kind};
use crate::frames::*;
use crate::gossip::Flood;
use crate::metrics::{Account, Class, Metrics, Purpose};
use crate::rng::{inv_norm, mix, unit, Rng};

pub const PRIMARY: u8 = 0;
pub const BACKUP: u8 = 1;
pub const STANDBY: u8 = 2;
pub const MESH: u8 = 3;

/// `[C]` SWIM: 1 s probe plus 3 s suspicion, rounded up.
const DETECT_SWIM: u64 = 5 * SEC;
/// `[A]` A client-only Leaf runs no SWIM and waits for the QUIC idle timeout.
const DETECT_IDLE: u64 = 30 * SEC;
pub const D_TARGET: usize = 8;
const D_MAX: usize = 12;
const LEGACY_MAX: usize = 50;
/// Nodes count as online for delivery and partition checks after this long.
pub const SETTLED: u64 = 30 * SEC;

#[derive(Clone, Copy, Debug)]
pub struct Link {
    pub peer: u32,
    /// Bit per topic: this end pushes eagerly to `peer`.
    pub eager: u16,
    pub role: u8,
    pub relayed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Nat {
    Direct,
    FullCone,
    Restricted,
    Symmetric,
    Cgnat,
}

pub struct Node {
    pub full: bool,
    /// Runs today's release in a mixed fleet.
    pub old: bool,
    /// Sessions with this node never negotiated Wave 2 control frames.
    pub unnegotiated: bool,
    pub nat: Nat,
    pub up: bool,
    pub since: u64,
    pub sleeper: bool,
    /// Slept or crashed inside the measured window.
    pub churned: bool,
    pub stall_until: u64,
    pub cpu_busy: u64,
    pub tx_busy: u64,
    pub links: Vec<Link>,
    /// Leaf side of Plane D, or leaf-filter leases on today's overlay.
    pub relays: Vec<Link>,
    /// Full side of `relays`.
    pub leaves: Vec<Link>,
    pub pending: u8,
    pub seed_link: Option<u32>,
    pub revoked: u64,
    pub wake_missing: u64,
    pub wake_attach: u64,
    pub maintained: [u32; TOPICS],
    pub reannounce_s: u64,
    pub reannounce_next: u64,
    pub reannounce_reset: u64,
    pub reannounce_armed: bool,
    pub snapshot_tokens: u8,
    pub snapshot_refill: u64,
    pub snapshot_sent: Vec<(u32, u64)>,
    /// Plane B link expiry times.
    pub direct: Vec<u64>,
}

impl Node {
    /// Online since the start, or for long enough before `at`.
    pub fn settled(&self, at: u64) -> bool {
        self.since == 0 || self.since + SETTLED <= at
    }
}

pub struct Sim {
    pub cfg: Config,
    pub policy: Policy,
    pub engine: Engine,
    pub rng: Rng,
    pub nodes: Vec<Node>,
    pub accounts: Vec<Account>,
    pub fulls: Vec<u32>,
    pub seeds: Vec<u32>,
    pub anchors: [u32; 2],
    pub ring: Ring,
    pub metrics: Metrics,
    pub floods: Vec<Flood>,
    pub live: Vec<u32>,
    pub pool: Vec<(Vec<u8>, Vec<u32>)>,
    pub sample_p: [f64; TOPICS],
    pub sample_acc: [f64; TOPICS],
    pub issued: u64,
    pub dms: Vec<crate::control::Dm>,
    pub shock_at: u64,
    pub end: u64,
    net_seed: u64,
    rtt_sigma: f64,
}

pub fn class_of(topic: usize) -> Class {
    match topic {
        IDENT | MACHINE => Class::Identity,
        CAPS | CAPS_REQ | CAPS_DIGEST => Class::Capabilities,
        REV1..=REV3 => Class::Revocation,
        CARDS => Class::Cards,
        GROUP => Class::Group,
        APP => Class::App,
        _ => Class::Dm,
    }
}

impl Sim {
    pub fn new(cfg: Config) -> Self {
        let mut rng = Rng::new(cfg.seed);
        let policy = cfg.policy();
        let n = cfg.n;
        let full_count = cfg.fulls();
        // Fulls take publicly reachable NAT classes first: an operator cannot relay
        // for Leaves from behind a symmetric NAT.
        let mut nats: Vec<Nat> = (0..n)
            .map(|i| match (i as f64 + 0.5) / n as f64 {
                x if x < 0.15 => Nat::Direct,
                x if x < 0.40 => Nat::FullCone,
                x if x < 0.70 => Nat::Restricted,
                x if x < 0.90 => Nat::Symmetric,
                _ => Nat::Cgnat,
            })
            .collect();
        rng.shuffle(&mut nats[full_count..]);
        let nodes: Vec<Node> = (0..n)
            .map(|i| {
                let full = i < full_count;
                // Seeds upgrade first, so a mixed fleet keeps its 16 seeds current.
                let old = i >= 16 && rng.chance(cfg.legacy_fraction);
                Node {
                    full,
                    old,
                    unnegotiated: old || (!policy.fixed && rng.chance(cfg.work.unnegotiated)),
                    nat: nats[i],
                    up: true,
                    since: 0,
                    sleeper: !full && rng.chance(0.2),
                    churned: false,
                    stall_until: 0,
                    cpu_busy: 0,
                    tx_busy: 0,
                    links: Vec::new(),
                    relays: Vec::new(),
                    leaves: Vec::new(),
                    pending: 0,
                    seed_link: None,
                    revoked: 0,
                    wake_missing: 0,
                    wake_attach: 0,
                    maintained: [0; TOPICS],
                    reannounce_s: REANNOUNCE_MIN_S,
                    reannounce_next: 0,
                    reannounce_reset: 0,
                    reannounce_armed: false,
                    snapshot_tokens: SNAPSHOT_BURST,
                    snapshot_refill: 0,
                    snapshot_sent: Vec::new(),
                    direct: Vec::new(),
                }
            })
            .collect();
        let net_seed = rng.next_u64();
        let fulls: Vec<u32> = (0..full_count as u32).collect();
        let ring = Ring::new(
            fulls
                .iter()
                .map(|&f| (mix(net_seed ^ u64::from(f)), f))
                .collect(),
        );
        let end = cfg.minutes * 60 * SEC;
        let shock_at = if cfg.faults == Faults::Shock {
            end / 4 * 3
        } else {
            u64::MAX
        };
        let mut sim = Self {
            policy,
            engine: Engine::default(),
            accounts: vec![Account::default(); n],
            nodes,
            seeds: fulls.iter().copied().take(16).collect(),
            anchors: [0, (full_count - 1).min(1) as u32],
            fulls,
            ring,
            metrics: Metrics::default(),
            floods: Vec::new(),
            live: Vec::new(),
            pool: Vec::new(),
            sample_p: [1.0; TOPICS],
            sample_acc: [0.5; TOPICS],
            issued: 0,
            dms: Vec::new(),
            shock_at,
            end,
            net_seed,
            rtt_sigma: (cfg.rtt_p95_ms / cfg.rtt_median_ms).ln() / 1.644_853_627,
            rng,
            cfg,
        };
        sim.build_topology();
        sim.plan_sampling();
        sim.schedule_workload();
        sim
    }

    /// Runs to the end of the simulated window.
    pub fn run(&mut self) {
        while let Some(e) = self.engine.pop(self.end) {
            self.dispatch(e);
        }
        self.finish_control();
    }

    fn dispatch(&mut self, e: Event) {
        let (a, b, c) = (e.a, e.b, e.c);
        match e.kind {
            Kind::Publish => self.on_publish(a, b as usize, c),
            Kind::Payload => self.on_payload(a, b, c, false),
            Kind::IHave => self.on_ihave(a, b, c),
            Kind::GraftTimer => self.on_graft_timer(a, b, c),
            Kind::Graft => self.on_graft(a, b, c),
            Kind::Prune => self.set_eager(b, c, a as usize, false),
            Kind::AntiEntropy => self.on_anti_entropy(a),
            Kind::FloodEnd => self.on_flood_end(a),
            Kind::LeafPush => self.on_payload(a, b, c, true),
            Kind::LeafDigest => self.on_digest(a, b, c),
            Kind::PullTimer => self.on_pull_timer(a, b, c),
            Kind::Pull => self.on_pull(a, b, c),
            Kind::LightPush => self.on_light_push(a, b, c),
            Kind::LightPushRetry => self.light_push(a, b, c as usize),
            Kind::Down => self.on_down(a),
            Kind::Up => self.on_up(a),
            Kind::Stall => {
                let until = self.engine.now + u64::from(b) * MS;
                let node = &mut self.nodes[a as usize];
                node.stall_until = node.stall_until.max(until);
            }
            Kind::LinkDead => self.on_link_dead(a, b),
            Kind::Break => self.on_break(a, b),
            Kind::Reconnect => self.on_reconnect(a, b),
            Kind::Attached => self.on_attached(a, b),
            Kind::Minute => self.on_minute(),
            Kind::Snapshot => self.on_snapshot(a, b, c),
            Kind::SnapshotDirect => self.learn_revocations(b, self.nodes[a as usize].revoked),
            Kind::AppPublish => self.on_app_publish(),
            Kind::Revoke => self.on_revoke(a),
            Kind::DmStart => self.on_dm_start(a),
            Kind::DmArrive => self.on_dm_arrive(a),
            Kind::DhtRefresh => self.on_dht_refresh(a, b),
            Kind::DhtProbe => self.on_dht_probe(a),
            Kind::RevSync => self.on_rev_sync(a, b == 0),
            Kind::RevSyncDone => self.learn_revocations(a, self.nodes[b as usize].revoked),
            Kind::Shock => self.on_shock(),
            Kind::TopologyCheck => self.on_topology_check(),
            Kind::WarmupEnd => self.on_warmup_end(),
        }
    }

    // ---- network model ----

    pub fn rtt(&self, a: u32, b: u32) -> u64 {
        let (lo, hi) = (a.min(b), a.max(b));
        let h = mix(self.net_seed ^ (u64::from(lo) << 32 | u64::from(hi)));
        let u = unit(mix(h));
        let ms = if unit(h) < 0.10 {
            5.0 + 20.0 * u
        } else {
            self.cfg.rtt_median_ms * (self.rtt_sigma * inv_norm(u)).exp()
        };
        (ms.min(2_000.0) * MS as f64) as u64
    }

    /// Round trip on an established link, through a seed when it is relayed.
    pub fn path_rtt(&self, a: u32, b: u32, relayed: bool) -> u64 {
        if relayed {
            let r = self.relay_for(a, b);
            self.rtt(a, r) + self.rtt(r, b)
        } else {
            self.rtt(a, b)
        }
    }

    fn relay_for(&self, a: u32, b: u32) -> u32 {
        let h = mix(self.net_seed ^ 0x5e1a ^ (u64::from(a.min(b)) << 32 | u64::from(a.max(b))));
        self.seeds[(h % self.seeds.len() as u64) as usize]
    }

    /// Whether a new connection ends up relayed after NAT traversal.
    pub fn needs_relay(&mut self, a: u32, b: u32) -> bool {
        let (x, y) = (self.nodes[a as usize].nat, self.nodes[b as usize].nat);
        let hard = |n| matches!(n, Nat::Symmetric | Nat::Cgnat);
        let direct = match (x.min(y), x.max(y)) {
            (Nat::Direct, _) => 1.0,
            (Nat::FullCone, _) => 0.90,
            (Nat::Restricted, o) if !hard(o) => 0.75,
            (Nat::Restricted, _) => 0.15,
            // `[M]` Upper end of the 5.7-8.6% hole-punch rate.
            _ => 0.086,
        };
        !self.rng.chance(direct)
    }

    /// Adds bytes to one end of a transfer, plus the leaf-service share of a Full.
    fn charge(&mut self, x: u32, other: u32, class: Class, purpose: Purpose, bytes: f64, tx: bool) {
        let service = self.policy.suppress_app
            && self.nodes[x as usize].full
            && !self.nodes[other as usize].full
            && (class as usize) < crate::metrics::PLAN_CLASSES
            && class != Class::Dht;
        let acc = &mut self.accounts[x as usize];
        let dir = if tx { &mut acc.tx } else { &mut acc.rx };
        dir[class as usize][purpose as usize] += bytes;
        if service && (self.policy.bounded || purpose == Purpose::Push || class == Class::Lease) {
            acc.leaf_service += bytes;
        }
    }

    /// Accounts for a transfer without simulating its timing.
    pub fn charge_pair(
        &mut self,
        from: u32,
        to: u32,
        class: Class,
        purpose: Purpose,
        bytes: f64,
        w: f64,
    ) {
        let dgrams = (bytes / DATAGRAM as f64).ceil();
        let wire = bytes + dgrams * DATAGRAM_OVERHEAD as f64;
        self.charge(
            from,
            to,
            class,
            purpose,
            wire * w / (1.0 - self.cfg.loss),
            true,
        );
        self.charge(to, from, class, purpose, wire * w, false);
    }

    /// Sends one frame on a QUIC stream. Loss costs retransmitted datagrams and
    /// round trips; a stalled end holds the frame; a sleeping receiver loses it.
    #[allow(clippy::too_many_arguments)]
    pub fn send(
        &mut self,
        start: u64,
        from: u32,
        to: u32,
        class: Class,
        purpose: Purpose,
        bytes: u64,
        w: f64,
        relayed: bool,
    ) -> Option<u64> {
        let dgrams = bytes.div_ceil(DATAGRAM);
        let wire = bytes + dgrams * DATAGRAM_OVERHEAD;
        let mut sent = dgrams;
        let mut rounds = 0;
        if self.cfg.loss > 0.0 {
            let mut left = dgrams;
            while left > 0 && rounds < 10 {
                let clean = (1.0 - self.cfg.loss).powi(left as i32);
                if self.rng.f64() < clean {
                    break;
                }
                let mut lost = 0;
                for _ in 0..left {
                    lost += u64::from(self.rng.chance(self.cfg.loss));
                }
                left = lost.max(1);
                sent += left;
                rounds += 1;
            }
        }
        let tx = wire as f64 * sent as f64 / dgrams as f64 * w;
        self.charge(from, to, class, purpose, tx, true);
        if !self.nodes[to as usize].up {
            return None;
        }
        self.charge(to, from, class, purpose, wire as f64 * w, false);
        if relayed {
            let r = self.relay_for(from, to);
            self.accounts[r as usize].tx[Class::Relay as usize][0] += wire as f64 * w;
            self.accounts[r as usize].rx[Class::Relay as usize][0] += wire as f64 * w;
        }
        let rtt = self.path_rtt(from, to, relayed);
        let sender = &mut self.nodes[from as usize];
        // `[A]` 20 Mbit/s physical uplink.
        let service = wire * 2 / 5;
        // The queue is reserved from now, so a send planned for later does not block
        // frames that leave before it.
        sender.tx_busy = sender.tx_busy.max(self.engine.now) + service;
        let depart = sender.tx_busy.max(start.max(sender.stall_until) + service);
        let mut arrive = depart + rtt / 2 + rounds * (rtt * 5 / 4 + 25 * MS);
        let stall = self.nodes[to as usize].stall_until;
        if arrive < stall {
            let backoff = (stall - arrive).min(6 * SEC) as f64 / 2.0;
            arrive = stall + rtt / 2 + (self.rng.f64() * backoff) as u64;
        }
        Some(arrive)
    }

    /// Queues one ML-DSA-65 verify on the node's workers and returns its finish time.
    pub fn verify(&mut self, x: u32, t: u64, w: f64) -> u64 {
        let node = &mut self.nodes[x as usize];
        node.cpu_busy = node.cpu_busy.max(t) + VERIFY_US / VERIFY_WORKERS;
        self.accounts[x as usize].cpu_us += VERIFY_US as f64 * w;
        node.cpu_busy
    }

    /// DHT id of a node.
    pub fn ring_id(&self, x: u32) -> u64 {
        mix(self.net_seed ^ u64::from(x))
    }

    // ---- topology ----

    /// Whether `x` receives `topic` by relay push instead of PlumTree.
    pub fn covered(&self, x: u32, topic: usize) -> bool {
        let n = &self.nodes[x as usize];
        !n.full
            && !n.old
            && ((self.policy.suppress_app && matches!(topic, APP | GROUP | CARDS))
                || (self.policy.suppress_discovery && is_discovery(topic)))
    }

    /// Topics that relays push to leases: today's filter covers application topics only.
    pub fn pushed(&self, topic: usize) -> bool {
        matches!(topic, APP | GROUP | CARDS)
            || (self.policy.suppress_discovery && is_discovery(topic))
    }

    /// Whether the node runs the P0/P1 fixes; nodes on today's release do not.
    pub fn fixed(&self, x: u32) -> bool {
        self.policy.fixed && !self.nodes[x as usize].old
    }

    /// A Leaf reaches PlumTree through its relays once the overlay is bounded.
    pub fn uses_relays(&self, x: u32) -> bool {
        self.policy.bounded && !self.nodes[x as usize].full
    }

    pub fn mesh(&self, x: u32) -> &Vec<Link> {
        let n = &self.nodes[x as usize];
        if self.uses_relays(x) {
            &n.relays
        } else {
            &n.links
        }
    }

    pub fn mesh_mut(&mut self, x: u32) -> &mut Vec<Link> {
        let relays = self.uses_relays(x);
        let n = &mut self.nodes[x as usize];
        if relays {
            &mut n.relays
        } else {
            &mut n.links
        }
    }

    pub fn relays_wanted(&self) -> usize {
        if self.policy.bounded {
            3
        } else {
            2
        }
    }

    fn link_cap(&self, x: u32) -> usize {
        if self.policy.bounded && !self.nodes[x as usize].old {
            D_MAX
        } else {
            LEGACY_MAX
        }
    }

    fn linked(&self, x: u32, y: u32) -> bool {
        self.nodes[x as usize].links.iter().any(|l| l.peer == y)
    }

    fn join(&mut self, x: u32, y: u32) {
        let relayed = self.needs_relay(x, y);
        for (a, b) in [(x, y), (y, x)] {
            self.nodes[a as usize].links.push(Link {
                peer: b,
                eager: 0,
                role: MESH,
                relayed,
            });
        }
    }

    fn unlink(&mut self, x: u32, y: u32) {
        self.nodes[x as usize].links.retain(|l| l.peer != y);
        self.nodes[y as usize].links.retain(|l| l.peer != x);
    }

    fn build_topology(&mut self) {
        let mesh_nodes = if self.policy.bounded {
            self.fulls.len()
        } else {
            self.cfg.n
        };
        let target = if self.policy.bounded {
            D_TARGET
        } else {
            LEGACY_MAX
        };
        for x in 0..mesh_nodes as u32 {
            // A ring first, so the start graph is connected as a joined overlay is.
            let y = (x + 1) % mesh_nodes as u32;
            if x != y && !self.linked(x, y) {
                self.join(x, y);
            }
        }
        for x in 0..mesh_nodes as u32 {
            if mesh_nodes <= target + 1 {
                for y in x + 1..mesh_nodes as u32 {
                    if !self.linked(x, y) {
                        self.join(x, y);
                    }
                }
                continue;
            }
            for _ in 0..target * 6 {
                if self.nodes[x as usize].links.len() >= target {
                    break;
                }
                let y = self.rng.below(mesh_nodes) as u32;
                let room = self.nodes[y as usize].links.len() < self.link_cap(y);
                if y != x && room && !self.linked(x, y) {
                    self.join(x, y);
                }
            }
        }
        for x in 0..self.cfg.n as u32 {
            if self.policy.bounded && self.nodes[x as usize].full && x as usize >= self.seeds.len()
            {
                let i = self.rng.below(self.seeds.len());
                self.nodes[x as usize].seed_link = Some(self.seeds[i]);
            }
            if !self.nodes[x as usize].full {
                for _ in 0..self.relays_wanted() {
                    if let Some(f) = self.pick_relay(x) {
                        self.attach(x, f);
                    }
                }
            }
        }
    }

    /// Lowest-RTT candidate out of a small random sample of Fulls with room.
    fn pick_relay(&mut self, x: u32) -> Option<u32> {
        let mut best: Option<(u64, u32)> = None;
        for _ in 0..8 {
            let f = self.fulls[self.rng.below(self.fulls.len())];
            let node = &self.nodes[f as usize];
            let taken = self.nodes[x as usize].relays.iter().any(|l| l.peer == f);
            if !node.up || node.old || taken || node.leaves.len() >= self.cfg.leaf_inbound_max {
                continue;
            }
            let rtt = self.rtt(x, f);
            if best.is_none_or(|b| rtt < b.0) {
                best = Some((rtt, f));
            }
        }
        best.map(|b| b.1)
    }

    fn attach(&mut self, leaf: u32, full: u32) {
        let role = self.nodes[leaf as usize].relays.len() as u8;
        // The Primary pushes every topic; the Leaf publishes through it.
        let eager = if role == PRIMARY { u16::MAX } else { 0 };
        let link = |peer| Link {
            peer,
            eager,
            role,
            relayed: false,
        };
        self.nodes[leaf as usize].relays.push(link(full));
        let leaves = &mut self.nodes[full as usize].leaves;
        // A Leaf that returns before the Full noticed its absence replaces its old lease.
        leaves.retain(|l| l.peer != leaf);
        leaves.push(link(leaf));
    }

    /// Drops one lease and promotes the remaining relays in order.
    fn detach(&mut self, leaf: u32, full: u32) {
        self.nodes[leaf as usize].relays.retain(|l| l.peer != full);
        self.nodes[full as usize].leaves.retain(|l| l.peer != leaf);
        for i in 0..self.nodes[leaf as usize].relays.len() {
            let link = &mut self.nodes[leaf as usize].relays[i];
            if link.role as usize == i {
                continue;
            }
            link.role = i as u8;
            if i == 0 {
                link.eager = u16::MAX;
            }
            let peer = link.peer;
            for l in &mut self.nodes[peer as usize].leaves {
                if l.peer == leaf {
                    l.role = i as u8;
                    if i == 0 {
                        l.eager = u16::MAX;
                    }
                }
            }
            self.charge_pair(
                leaf,
                peer,
                Class::Lease,
                Purpose::Push,
                SMALL_RPC as f64,
                1.0,
            );
        }
    }

    /// Dials relays until the Leaf has its full set of leases.
    fn ensure_relays(&mut self, leaf: u32) {
        let now = self.engine.now;
        let node = &self.nodes[leaf as usize];
        if !node.up || node.full {
            return;
        }
        let missing = self
            .relays_wanted()
            .saturating_sub(node.relays.len() + node.pending as usize);
        for _ in 0..missing {
            let Some(f) = self.pick_relay(leaf) else {
                break;
            };
            self.nodes[leaf as usize].pending += 1;
            if self.policy.bounded {
                self.handshake(leaf, f, Class::Overlay);
            }
            // Two round trips to connect, one for the lease.
            let start = now.max(self.nodes[leaf as usize].stall_until);
            let t = start + 3 * self.rtt(leaf, f);
            self.engine.at(t, Kind::Attached, leaf, f, 0);
        }
    }

    pub fn handshake(&mut self, client: u32, server: u32, class: Class) {
        let p = Purpose::Payload;
        self.charge_pair(client, server, class, p, HANDSHAKE_CLIENT as f64, 1.0);
        self.charge_pair(server, client, class, p, HANDSHAKE_SERVER as f64, 1.0);
        self.accounts[client as usize].cpu_us += VERIFY_US as f64;
        self.accounts[server as usize].cpu_us += VERIFY_US as f64;
    }

    fn on_attached(&mut self, leaf: u32, full: u32) {
        let node = &mut self.nodes[leaf as usize];
        node.pending = node.pending.saturating_sub(1);
        if !node.up {
            return;
        }
        if node.relays.iter().any(|l| l.peer == full) {
            // Two dials picked the same Full; look for another.
            self.ensure_relays(leaf);
            return;
        }
        if node.relays.len() >= self.relays_wanted() {
            return;
        }
        if !self.nodes[full as usize].up {
            self.engine
                .at(self.engine.now + SEC, Kind::Reconnect, leaf, leaf, 0);
            return;
        }
        self.attach(leaf, full);
        self.charge_pair(
            leaf,
            full,
            Class::Lease,
            Purpose::Push,
            SMALL_RPC as f64,
            1.0,
        );
        self.catch_up(leaf, full);
        if self.policy.bounded {
            self.mark_attached(leaf);
            self.peer_appeared(leaf);
            if self.policy.dht {
                self.engine.at(self.engine.now, Kind::RevSync, leaf, 1, 0);
            } else {
                self.queue_snapshot(full, leaf);
            }
        }
    }

    pub fn mark_attached(&mut self, x: u32) {
        let now = self.engine.now;
        let node = &mut self.nodes[x as usize];
        if node.wake_missing != 0 && node.wake_attach == 0 {
            node.wake_attach = now;
        }
    }

    // ---- lifecycle ----

    fn on_down(&mut self, x: u32) {
        let now = self.engine.now;
        let node = &mut self.nodes[x as usize];
        if !node.up {
            return;
        }
        node.up = false;
        node.churned |= now >= self.cfg.warmup_minutes * 60 * SEC;
        node.pending = 0;
        let links = std::mem::take(&mut node.links);
        let relays = std::mem::take(&mut node.relays);
        let leaves = std::mem::take(&mut node.leaves);
        for l in links {
            self.engine
                .at(now + DETECT_SWIM, Kind::LinkDead, l.peer, x, 0);
        }
        for l in relays.into_iter().chain(leaves) {
            let wait = if self.policy.bounded {
                DETECT_IDLE
            } else {
                DETECT_SWIM
            };
            self.engine.at(now + wait, Kind::LinkDead, l.peer, x, 0);
        }
        if now != self.shock_at || !self.nodes[x as usize].full {
            let mean = if self.nodes[x as usize].full {
                300.0
            } else {
                600.0
            };
            let back = now + self.exp_us(mean);
            self.engine.at(back, Kind::Up, x, 0, 0);
        }
    }

    pub fn exp_us(&mut self, mean_s: f64) -> u64 {
        (self.rng.exp(mean_s) * SEC as f64) as u64
    }

    fn schedule_sleep(&mut self, x: u32) {
        let node = &self.nodes[x as usize];
        if self.cfg.faults == Faults::Clean || !(node.full || node.sleeper) {
            return;
        }
        // 98% uptime with a five-minute outage; or a 25 min laptop session.
        let mean = if node.full { 14_700.0 } else { 1_500.0 };
        let t = self.engine.now + self.exp_us(mean);
        self.engine.at(t, Kind::Down, x, 0, 0);
    }

    fn on_up(&mut self, x: u32) {
        let now = self.engine.now;
        let missing = self.issued & !self.nodes[x as usize].revoked;
        let node = &mut self.nodes[x as usize];
        node.up = true;
        node.since = now;
        node.stall_until = 0;
        node.wake_missing = missing;
        node.wake_attach = 0;
        self.schedule_sleep(x);
        if self.uses_relays(x) {
            self.ensure_relays(x);
        } else if self.policy.bounded {
            for _ in 0..D_TARGET {
                self.dial_mesh(x);
            }
        } else {
            self.ensure_relays(x);
            for _ in 0..LEGACY_MAX.min(self.cfg.n - 1) {
                let y = self.rng.below(self.cfg.n) as u32;
                let t = now + self.rng.below((10 * SEC) as usize) as u64 + 2 * self.rtt(x, y);
                self.engine.at(t, Kind::Reconnect, x, y, 0);
            }
        }
        if self.policy.dht && !self.nodes[x as usize].old {
            self.dht_wake_publish(x);
        }
    }

    /// Dials one random Full for the bounded overlay.
    pub fn dial_mesh(&mut self, x: u32) {
        for _ in 0..16 {
            let y = self.fulls[self.rng.below(self.fulls.len())];
            let room = self.nodes[y as usize].links.len() < self.link_cap(y);
            if y != x && room && self.nodes[y as usize].up && !self.linked(x, y) {
                self.handshake(x, y, Class::Overlay);
                let t = self.engine.now + 3 * self.rtt(x, y);
                self.engine.at(t, Kind::Reconnect, x, y, 0);
                return;
            }
        }
    }

    fn on_link_dead(&mut self, x: u32, gone: u32) {
        let back = self.nodes[gone as usize].up;
        if self.nodes[x as usize].full
            && self.nodes[x as usize].leaves.iter().any(|l| l.peer == gone)
        {
            let live = back && self.nodes[gone as usize].relays.iter().any(|l| l.peer == x);
            if !live {
                self.nodes[x as usize].leaves.retain(|l| l.peer != gone);
            }
        }
        if self.nodes[x as usize].relays.iter().any(|l| l.peer == gone)
            && !self.nodes[gone as usize].leaves.iter().any(|l| l.peer == x)
        {
            self.detach(x, gone);
            self.ensure_relays(x);
        }
        if self.linked(x, gone) && !(back && self.linked(gone, x)) {
            self.nodes[x as usize].links.retain(|l| l.peer != gone);
            if self.policy.bounded
                && self.nodes[x as usize].up
                && self.nodes[x as usize].links.len() < D_TARGET
            {
                self.dial_mesh(x);
            }
        }
    }

    /// Transport-level break of a live link: NAT rebind, path change or idle close.
    fn on_break(&mut self, x: u32, y: u32) {
        let now = self.engine.now;
        if self.linked(x, y) {
            self.unlink(x, y);
            // `[A]` The transport supervisor needs 5 s on average; the 60 s redial
            // loop wins the race only when its tick comes first.
            let supervisor = self.exp_us(5.0);
            let tick = self.rng.below((60 * SEC) as usize) as u64;
            if tick < supervisor {
                self.metrics.redial_ok += 1.0;
                self.metrics.redial_attempts += 1.0;
            }
            self.handshake(x, y, Class::Overlay);
            self.engine
                .at(now + supervisor.min(tick), Kind::Reconnect, x, y, 0);
        } else if self.policy.bounded && self.nodes[x as usize].relays.iter().any(|l| l.peer == y) {
            self.detach(x, y);
            let t = now + self.exp_us(5.0);
            self.engine.at(t, Kind::Reconnect, x, x, 0);
        }
    }

    /// Completes a mesh dial. `x == y` asks a Leaf to refill its relay set.
    fn on_reconnect(&mut self, x: u32, y: u32) {
        if x == y {
            self.ensure_relays(x);
            return;
        }
        if !self.nodes[x as usize].up
            || !self.nodes[y as usize].up
            || self.linked(x, y)
            || self.nodes[x as usize].links.len() >= self.link_cap(x)
            || self.nodes[y as usize].links.len() >= self.link_cap(y)
        {
            return;
        }
        // `y` may still list the link from before `x` went down.
        self.nodes[y as usize].links.retain(|l| l.peer != x);
        self.join(x, y);
        for (a, b) in [(x, y), (y, x)] {
            self.mark_attached(a);
            self.peer_appeared(a);
            self.queue_snapshot(a, b);
            if self.policy.dht {
                self.engine.at(self.engine.now, Kind::RevSync, a, 1, 0);
            }
        }
    }

    fn on_shock(&mut self) {
        self.metrics.shocked = true;
        let mut victims = self.fulls.clone();
        self.rng.shuffle(&mut victims);
        victims.truncate((self.fulls.len() as f64 * 0.3).round() as usize);
        for v in victims {
            self.on_down(v);
        }
        for i in 1..=60 {
            self.engine
                .at(self.engine.now + i * 2 * SEC, Kind::TopologyCheck, 1, 0, 0);
        }
    }

    /// Counts connected components of the settled overlay and Leaves without a relay.
    pub fn on_topology_check(&mut self) {
        let now = self.engine.now;
        let settled = |n: &Node| n.up && n.settled(now);
        let count = if self.policy.bounded {
            self.fulls.len()
        } else {
            self.cfg.n
        };
        let mut root: Vec<u32> = (0..count as u32).collect();
        fn find(root: &mut [u32], mut x: u32) -> u32 {
            while root[x as usize] != x {
                root[x as usize] = root[root[x as usize] as usize];
                x = root[x as usize];
            }
            x
        }
        let mut parts = 0i64;
        for x in 0..count as u32 {
            if !settled(&self.nodes[x as usize]) {
                continue;
            }
            parts += 1;
            for l in &self.nodes[x as usize].links {
                if (l.peer as usize) < count && settled(&self.nodes[l.peer as usize]) {
                    let (a, b) = (find(&mut root, x), find(&mut root, l.peer));
                    if a != b {
                        root[a as usize] = b;
                        parts -= 1;
                    }
                }
            }
        }
        let orphans = if self.policy.bounded {
            self.nodes
                .iter()
                .filter(|n| !n.full && settled(n) && n.stall_until <= now)
                .filter(|n| !n.relays.iter().any(|l| self.nodes[l.peer as usize].up))
                .count()
        } else {
            0
        };
        let extra = (parts - 1).max(0) as f64;
        if now < self.shock_at {
            self.metrics.partitions.add(extra);
            self.metrics.orphan_leaves.add(orphans as f64);
        } else if self.metrics.heal_us.is_none()
            && now > self.shock_at + DETECT_SWIM
            && extra == 0.0
            && orphans == 0
        {
            self.metrics.heal_us = Some(now - self.shock_at);
        }
    }

    fn on_warmup_end(&mut self) {
        self.accounts.fill(Account::default());
        for n in &mut self.nodes {
            n.churned = !n.up;
        }
        let m = &mut self.metrics;
        m.digest_pulls = 0;
        m.single_sig_unservable = 0;
        m.snapshot_rounds = 0.0;
        m.redial_attempts = 0.0;
        m.redial_ok = 0.0;
        m.gossip_copies_leaf = [0.0; 2];
        m.gossip_copies_full = [0.0; 2];
        m.push_first = 0.0;
        m.push_deduped = 0.0;
        m.ihave_bytes = 0.0;
        m.ihave_signed_bytes = 0.0;
        m.graft_armed = 0.0;
        m.graft_primary = 0.0;
        m.graft_fallback = 0.0;
    }

    pub fn start_churn(&mut self) {
        for x in 0..self.cfg.n as u32 {
            self.schedule_sleep(x);
        }
    }
}
