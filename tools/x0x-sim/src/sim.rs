//! Simulator state, network model, topology and node lifecycle.
//! Gossip and leaf delivery are in `gossip.rs`; control planes, DMs and the DHT in `control.rs`.

use crate::config::{is_discovery, Config, Faults, Policy};
use crate::dht::Ring;
use crate::engine::{Engine, Event, Kind};
use crate::frames::*;
use crate::gossip::{Announce, Flood, Rounds, SLOTS};
use crate::metrics::{Account, Class, Metrics, Purpose};
use crate::queue::Queue;
use crate::quic::{Quic, Slab, Then, NIL};
use crate::rng::{inv_norm, mix, unit, Rng};
use crate::upload::UploadCap;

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
/// Time a message has to arrive before it counts as lost.
pub const BUDGET: u64 = 30 * SEC;
/// SIM-PLAN gives the overlay 60 s to heal after a mass crash.
pub const HEAL_WINDOW: u64 = 60 * SEC;

/// Removes the link to `peer` and returns its connection.
fn take_link(links: &mut Vec<Link>, peer: u32) -> u32 {
    let at = links.iter().position(|l| l.peer == peer);
    at.map_or(NIL, |i| links.remove(i).conn)
}

/// Position of a message relative to the mass crash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Before,
    /// Its 30 s budget overlaps the crash, or it was sent in the healing window.
    Healing,
    After,
}

#[derive(Clone, Copy, Debug)]
pub struct Link {
    pub peer: u32,
    /// Bit per topic: this end pushes eagerly to `peer`.
    pub eager: u16,
    pub role: u8,
    pub relayed: bool,
    /// The session never negotiated Wave 2 control frames.
    pub legacy: bool,
    /// Time of the connection (ms) and its slot in `Quic::conns`, `NIL` before the first
    /// frame.
    pub since: u32,
    pub conn: u32,
    /// Per topic: no graft of `peer` before this time (ms), after a prune.
    pub backoff: [u32; TOPICS],
    /// Per topic: last wire PRUNE sent to `peer` (ms, plus one).
    pub pruned_at: [u32; TOPICS],
}

impl Link {
    fn new(peer: u32, role: u8, now: u64) -> Self {
        Self {
            peer,
            eager: 0,
            role,
            relayed: false,
            legacy: false,
            since: (now / MS) as u32,
            conn: NIL,
            backoff: [0; TOPICS],
            pruned_at: [0; TOPICS],
        }
    }

    pub fn is_eager(&self, topic: usize) -> bool {
        self.eager >> topic & 1 == 1
    }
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
    pub nat: Nat,
    pub up: bool,
    pub since: u64,
    pub sleeper: bool,
    /// Slept or crashed inside the measured window.
    pub churned: bool,
    pub stall_until: u64,
    pub cpu: Queue,
    pub uplink: Queue,
    pub cap: UploadCap,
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
    /// Second (plus one) of the last change to the overlay links.
    pub links_changed: u32,
    /// Second (plus one) of the last first receipt per topic.
    pub cached: [u32; TOPICS],
    /// Open snapshot floods that this relay holds, for Leaves that attach.
    pub recent: Vec<u32>,
    /// Messages that wait for the next `IHAVE` flush, per flush interval.
    pub announce: [Vec<Announce>; SLOTS],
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

    /// Start of the waking clock: the first attach, or the wake itself before that.
    pub fn wake_start(&self) -> u64 {
        if self.wake_attach == 0 {
            self.since
        } else {
            self.wake_attach
        }
    }
}

pub struct Sim {
    pub cfg: Config,
    pub policy: Policy,
    pub engine: Engine,
    pub rng: Rng,
    /// Topology, sleep, stalls and breaks. The same seed gives the same wakes whatever
    /// the traffic does.
    pub life: Rng,
    /// Revocation traffic, which is never sampled.
    pub rev_rng: Rng,
    pub nodes: Vec<Node>,
    pub accounts: Vec<Account>,
    pub fulls: Vec<u32>,
    pub seeds: Vec<u32>,
    /// Nodes that hold overlay links, in id order.
    pub members: Vec<u32>,
    pub anchors: [u32; 2],
    pub ring: Ring,
    pub metrics: Metrics,
    pub floods: Vec<Flood>,
    pub live: Vec<u32>,
    pub pool: Vec<(Vec<u8>, Vec<[u32; 2]>)>,
    /// Message ids of the `IHAVE` frames in flight that carry more than one.
    pub batches: Slab<Vec<u32>>,
    pub quic: Quic,
    pub rounds: Vec<Rounds>,
    /// Floods started per topic in this minute and in the last one, skipped ones included.
    pub started: [[f64; 2]; TOPICS],
    pub sample_p: [f64; TOPICS],
    pub sample_acc: [f64; TOPICS],
    /// Smoothed time between two simulated floods of a sampled topic, and the last one's
    /// start. It begins as the configured workload rate.
    pub sample_gap: [f64; TOPICS],
    pub sample_gap_max: f64,
    pub sample_last: [u64; TOPICS],
    pub issued: u64,
    pub dms: Vec<crate::control::Dm>,
    pub shock_at: u64,
    pub warm: u64,
    pub end: u64,
    /// Start of the current load sample.
    load_since: u64,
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

/// Revocation traffic, which is never sampled, has its own random stream.
pub fn stream<'a>(rng: &'a mut Rng, rev: &'a mut Rng, class: Class) -> &'a mut Rng {
    if class == Class::Revocation {
        rev
    } else {
        rng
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
                    nat: nats[i],
                    up: true,
                    since: 0,
                    sleeper: !full && rng.chance(0.2),
                    churned: false,
                    stall_until: 0,
                    cpu: Queue::default(),
                    uplink: Queue::default(),
                    cap: UploadCap::new(if full { 0.0 } else { cfg.leaf_cap_bytes_per_s }),
                    links: Vec::new(),
                    relays: Vec::new(),
                    leaves: Vec::new(),
                    pending: 0,
                    seed_link: None,
                    revoked: u64::from(cfg.work.revoked_before) << 63,
                    wake_missing: 0,
                    wake_attach: 0,
                    maintained: [0; TOPICS],
                    links_changed: 0,
                    cached: [0; TOPICS],
                    recent: Vec::new(),
                    announce: Default::default(),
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
            // A node on today's release stores no records.
            fulls
                .iter()
                .filter(|&&f| !nodes[f as usize].old)
                .map(|&f| (mix(net_seed ^ u64::from(f)), f))
                .collect(),
        );
        let (warm, end) = cfg.window_us();
        let shock_at = if cfg.faults == Faults::Shock {
            end / 4 * 3
        } else {
            u64::MAX
        };
        let mut sim = Self {
            policy,
            engine: Engine::default(),
            accounts: vec![Account::default(); n],
            members: (0..n as u32)
                .filter(|&x| {
                    let node = &nodes[x as usize];
                    !policy.bounded || node.full || node.old
                })
                .collect(),
            nodes,
            seeds: fulls.iter().copied().take(16).collect(),
            anchors: [0, (full_count - 1).min(1) as u32],
            fulls,
            ring,
            metrics: Metrics::default(),
            floods: Vec::new(),
            live: Vec::new(),
            pool: Vec::new(),
            batches: Slab::default(),
            quic: Quic::default(),
            rounds: vec![Rounds::default(); TOPICS],
            started: [[0.0; 2]; TOPICS],
            sample_p: [1.0; TOPICS],
            sample_acc: [0.5; TOPICS],
            sample_gap: [1.0; TOPICS],
            sample_gap_max: 0.0,
            sample_last: [u64::MAX; TOPICS],
            issued: 0,
            dms: Vec::new(),
            shock_at,
            warm,
            end,
            load_since: 0,
            net_seed,
            rtt_sigma: (cfg.rtt_p95_ms / cfg.rtt_median_ms).ln() / 1.644_853_627,
            life: Rng::new(mix(cfg.seed ^ 0x11fe)),
            rev_rng: Rng::new(mix(cfg.seed ^ 0x4e70)),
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

    pub fn dispatch(&mut self, e: Event) {
        let (a, b, c) = (e.a, e.b, e.c);
        match e.kind {
            Kind::Publish => self.on_publish(a, b as usize, c),
            Kind::Payload => self.on_payload(a, b, c, false),
            Kind::IHave => self.on_ihave(&[a], b, c),
            Kind::GraftTimer => self.on_graft_timer(a, b, c),
            Kind::Graft => self.on_graft(a, b, c),
            Kind::Prune => self.on_wire_prune(b, c, a as usize),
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
            Kind::AppPublish => self.on_app_publish(),
            Kind::Revoke => self.on_revoke(a),
            Kind::DmStart => self.on_dm_start(a),
            Kind::DmArrive => self.on_dm_arrive(a),
            Kind::DhtRefresh => self.on_dht_refresh(a, b),
            Kind::DhtProbe => self.on_dht_probe(a),
            Kind::RevSync => self.on_rev_sync(a, b == 0),
            Kind::RevSyncAsk => self.on_rev_sync_ask(a, b, c),
            Kind::RevSyncDone => self.learn_revocations(a, self.nodes[b as usize].revoked),
            Kind::Shock => self.on_shock(),
            Kind::TopologyCheck => self.on_topology_check(),
            Kind::WarmupEnd => self.on_warmup_end(),
            Kind::IHaveBatch => {
                let ids = self.batches.take(a);
                self.on_ihave(&ids, b, c);
            }
            Kind::Flush => self.on_flush(a, b as usize),
            Kind::Open => self.on_open(a),
            Kind::Pump => self.on_pump(a, b),
            Kind::Acked => self.on_acked(a, b, c),
            Kind::LostLate => self.on_lost_late(a, b, c),
            Kind::Pto => self.on_pto(a, b, c),
        }
    }

    /// Phase of a message with a 30 s delivery budget.
    pub fn phase(&self, sent: u64) -> Phase {
        if sent.saturating_add(BUDGET) <= self.shock_at {
            Phase::Before
        } else if sent < self.shock_at.saturating_add(HEAL_WINDOW) {
            Phase::Healing
        } else {
            Phase::After
        }
    }

    /// Phase of a check that takes no time, such as a lookup or a topology count.
    pub fn phase_now(&self) -> Phase {
        let now = self.engine.now;
        if now < self.shock_at {
            Phase::Before
        } else if now < self.shock_at.saturating_add(HEAL_WINDOW) {
            Phase::Healing
        } else {
            Phase::After
        }
    }

    // ---- network model ----

    pub fn rtt(&self, a: u32, b: u32) -> u64 {
        if self.cfg.lan {
            return (self.cfg.rtt_median_ms * MS as f64) as u64;
        }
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

    /// Probability that a new connection is direct after NAT traversal.
    pub fn direct_odds(&self, a: u32, b: u32) -> f64 {
        if self.cfg.lan {
            return 1.0;
        }
        let (x, y) = (self.nodes[a as usize].nat, self.nodes[b as usize].nat);
        let hard = |n| matches!(n, Nat::Symmetric | Nat::Cgnat);
        match (x.min(y), x.max(y)) {
            (Nat::Direct, _) => 1.0,
            (Nat::FullCone, _) => 0.90,
            (Nat::Restricted, o) if !hard(o) => 0.75,
            (Nat::Restricted, _) => 0.15,
            // `[M]` Upper end of the 5.7-8.6% hole-punch rate.
            _ => 0.086,
        }
    }

    /// Adds bytes to one end of a transfer, plus the leaf-service share of a Full.
    /// `app` counts the frame, `wire` everything in UDP payloads.
    #[allow(clippy::too_many_arguments)]
    pub fn charge(
        &mut self,
        x: u32,
        other: u32,
        class: Class,
        purpose: Purpose,
        app: f64,
        wire: f64,
        tx: bool,
    ) {
        let service = self.policy.suppress_app
            && self.nodes[x as usize].full
            && !self.nodes[other as usize].full
            && (self.uses_relays(other) || purpose == Purpose::Push || class == Class::Lease)
            && (class as usize) < crate::metrics::PLAN_CLASSES
            && class != Class::Dht;
        let acc = &mut self.accounts[x as usize];
        let (apps, wires) = if tx {
            (&mut acc.app_tx, &mut acc.tx)
        } else {
            (&mut acc.app_rx, &mut acc.rx)
        };
        apps[class as usize][purpose as usize] += app;
        wires[class as usize][purpose as usize] += wire;
        if service {
            acc.leaf_service += wire;
        }
    }

    /// Microseconds that `bytes` occupy the uplink of a node.
    pub fn airtime(&self, bytes: f64) -> f64 {
        bytes * SEC as f64 / self.cfg.uplink_bytes_per_s
    }

    /// Accounts for a transfer without simulating its timing. Its bytes count toward the
    /// offered load and the upload cap, but do not delay other frames.
    pub fn charge_pair(
        &mut self,
        from: u32,
        to: u32,
        class: Class,
        purpose: Purpose,
        bytes: f64,
        w: f64,
    ) {
        self.transfer(from, to, class, purpose, bytes, w, true);
    }

    /// `framed` marks application bytes; a QUIC handshake has none.
    #[allow(clippy::too_many_arguments)]
    fn transfer(
        &mut self,
        from: u32,
        to: u32,
        class: Class,
        purpose: Purpose,
        bytes: f64,
        w: f64,
        framed: bool,
    ) {
        let app = if framed { bytes * w } else { 0.0 };
        let dgrams = (bytes / DATAGRAM as f64).ceil();
        let wire = (bytes + dgrams * DATAGRAM_OVERHEAD as f64) * w;
        let sent = wire / (1.0 - self.cfg.loss);
        let acks = dgrams * ACK_BYTES * w;
        self.charge(from, to, class, purpose, app, sent, true);
        self.charge(to, from, class, purpose, app, wire, false);
        self.charge(to, from, class, purpose, 0.0, acks, true);
        self.charge(from, to, class, purpose, 0.0, acks, false);
        let now = self.engine.now;
        let (out, back) = (self.airtime(sent), self.airtime(acks));
        self.nodes[from as usize].uplink.note(out);
        self.nodes[from as usize].cap.spend(now, app);
        self.nodes[to as usize].uplink.note(back);
    }

    /// Sends one frame on a QUIC stream and raises `then` when all of it has arrived. A
    /// sleeping receiver loses it. `flood` names the flood that the frame belongs to.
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
        flood: Option<u32>,
        then: Option<Then>,
    ) {
        let parts = [(class, bytes as f64)];
        self.send_parts(start, from, to, &parts, purpose, w, relayed, flood, then);
    }

    /// As `send`, for a frame whose bytes belong to several classes.
    #[allow(clippy::too_many_arguments)]
    pub fn send_parts(
        &mut self,
        start: u64,
        from: u32,
        to: u32,
        parts: &[(Class, f64)],
        purpose: Purpose,
        w: f64,
        relayed: bool,
        flood: Option<u32>,
        then: Option<Then>,
    ) {
        let now = self.engine.now;
        let bytes: f64 = parts.iter().map(|p| p.1).sum();
        let dgrams = (bytes / DATAGRAM as f64).ceil();
        let up = self.nodes[to as usize].up;
        // Retransmissions are charged when they leave.
        let wire = (bytes + dgrams * DATAGRAM_OVERHEAD as f64) * w;
        let acks = dgrams * ACK_BYTES * w;
        for &(class, part) in parts {
            let share = part / bytes;
            let app = part * w;
            self.charge(from, to, class, purpose, app, wire * share, true);
            if up {
                self.charge(to, from, class, purpose, app, wire * share, false);
                self.charge(to, from, class, purpose, 0.0, acks * share, true);
                self.charge(from, to, class, purpose, 0.0, acks * share, false);
            }
        }
        let injected = flood.is_some_and(|m| self.floods[m as usize].injected);
        if injected {
            self.accounts[from as usize].injected += wire;
        }
        let mut gap = 0;
        // What the uplink carries for one frame, retransmissions included.
        let service = self.airtime(wire / w / (1.0 - self.cfg.loss));
        let sender = &mut self.nodes[from as usize];
        if let (Some(m), true) = (flood, w > 1.0) {
            let topic = self.floods[m as usize].topic;
            gap = self.sample_gap[topic] as u64;
            sender.uplink.represent(now, topic, service, w, gap);
            sender.cap.represent(now, topic, bytes, w, gap);
        }
        sender.cap.spend(now, bytes);
        if up {
            let back = self.airtime(acks);
            self.nodes[to as usize].uplink.note(back);
            if injected {
                self.accounts[to as usize].injected += wire;
            }
            if relayed {
                let r = self.relay_for(from, to);
                self.accounts[r as usize].tx[Class::Relay as usize][0] += wire;
                self.accounts[r as usize].rx[Class::Relay as usize][0] += wire;
                let through = self.airtime(wire);
                self.nodes[r as usize].uplink.note(through);
            }
        }
        let class = parts[0].0;
        let bytes = bytes.ceil() as u64;
        self.open_stream(
            start, from, to, relayed, class, purpose, bytes, w, gap, injected, then,
        );
    }

    /// Queues one ML-DSA-65 verify on the node's workers and returns its finish time.
    pub fn verify(&mut self, x: u32, m: u32) -> u64 {
        let now = self.engine.now;
        let work = VERIFY_US as f64 / VERIFY_WORKERS as f64;
        let f = &self.floods[m as usize];
        let cpu = &mut self.nodes[x as usize].cpu;
        if f.weight > 1.0 {
            let gap = self.sample_gap[f.topic] as u64;
            cpu.represent(now, f.topic, work, f.weight, gap);
        }
        self.accounts[x as usize].cpu_us += VERIFY_US as f64 * f.weight;
        let rng = stream(&mut self.rng, &mut self.rev_rng, class_of(f.topic));
        cpu.push(now, work, rng)
    }

    /// Closes the load sample that started at the last call.
    pub fn sample_load(&mut self) {
        let now = self.engine.now;
        let span = (now - self.load_since) as f64;
        self.load_since = now;
        for (node, acc) in self.nodes.iter_mut().zip(&mut self.accounts) {
            let (up, verify) = (node.uplink.take_load(now), node.cpu.take_load(now));
            // A part of a minute is not a 60 s load.
            if span >= 59.0 * SEC as f64 && now > self.warm {
                acc.uplink.add(up.0 / span, up.1);
                acc.verify.add(verify.0 / span, verify.1);
            }
        }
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

    /// A Leaf reaches PlumTree through its relays once the overlay is bounded. A Leaf on
    /// today's release keeps its own overlay links.
    pub fn uses_relays(&self, x: u32) -> bool {
        let n = &self.nodes[x as usize];
        self.policy.bounded && !n.full && !n.old
    }

    /// Whether `x` keeps the 8 to 12 link view of Change 2.
    pub fn bounded_full(&self, x: u32) -> bool {
        let n = &self.nodes[x as usize];
        self.policy.bounded && n.full && !n.old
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

    pub fn relays_wanted(&self, x: u32) -> usize {
        if self.uses_relays(x) {
            3
        } else {
            2
        }
    }

    fn link_cap(&self, x: u32) -> usize {
        if self.bounded_full(x) {
            D_MAX
        } else {
            LEGACY_MAX
        }
    }

    fn linked(&self, x: u32, y: u32) -> bool {
        self.nodes[x as usize].links.iter().any(|l| l.peer == y)
    }

    fn join(&mut self, x: u32, y: u32) {
        let direct = self.direct_odds(x, y);
        let relayed = !self.life.chance(direct);
        let legacy = self.nodes[x as usize].old
            || self.nodes[y as usize].old
            || (!self.policy.fixed && self.life.chance(self.cfg.work.unnegotiated));
        let now = self.engine.now;
        for (a, b) in [(x, y), (y, x)] {
            self.nodes[a as usize].links.push(Link {
                relayed,
                legacy,
                ..Link::new(b, MESH, now)
            });
            self.links_changed(a);
            self.key_cache_hello(a, b);
        }
    }

    fn links_changed(&mut self, x: u32) {
        self.nodes[x as usize].links_changed = (self.engine.now / SEC) as u32 + 1;
    }

    fn unlink(&mut self, x: u32, y: u32) {
        for (a, b) in [(x, y), (y, x)] {
            let c = take_link(&mut self.nodes[a as usize].links, b);
            self.close_conn(c);
            self.links_changed(a);
        }
    }

    fn build_topology(&mut self) {
        let members = self.members.clone();
        for (i, &x) in members.iter().enumerate() {
            // A ring first, so the start graph is connected as a joined overlay is.
            let y = members[(i + 1) % members.len()];
            if x != y && !self.linked(x, y) {
                self.join(x, y);
            }
        }
        for (i, &x) in members.iter().enumerate() {
            let target = if self.bounded_full(x) {
                D_TARGET
            } else {
                LEGACY_MAX
            };
            if members.len() <= target + 1 {
                for &y in &members[i + 1..] {
                    let room = |z: u32| self.nodes[z as usize].links.len() < self.link_cap(z);
                    if room(x) && room(y) && !self.linked(x, y) {
                        self.join(x, y);
                    }
                }
                continue;
            }
            for _ in 0..target * 6 {
                if self.nodes[x as usize].links.len() >= target {
                    break;
                }
                let y = members[self.life.below(members.len())];
                let room = self.nodes[y as usize].links.len() < self.link_cap(y);
                if y != x && room && !self.linked(x, y) {
                    self.join(x, y);
                }
            }
        }
        for x in 0..self.cfg.n as u32 {
            if self.bounded_full(x) && x as usize >= self.seeds.len() {
                let i = self.life.below(self.seeds.len());
                self.nodes[x as usize].seed_link = Some(self.seeds[i]);
            }
            if !self.nodes[x as usize].full {
                for _ in 0..self.relays_wanted(x) {
                    if let Some(f) = self.pick_relay(x) {
                        self.attach(x, f);
                    }
                }
            }
        }
    }

    /// Lowest-RTT candidate out of a small random sample of Fulls with room. The Leaf
    /// does not know which Fulls are down until a dial times out.
    fn pick_relay(&mut self, x: u32) -> Option<u32> {
        let mut best: Option<(u64, u32)> = None;
        for _ in 0..8 {
            let f = self.fulls[self.life.below(self.fulls.len())];
            let node = &self.nodes[f as usize];
            let taken = self.nodes[x as usize].relays.iter().any(|l| l.peer == f);
            if node.old || taken || node.leaves.len() >= self.cfg.leaf_inbound_max {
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
        let legacy = self.nodes[leaf as usize].old || self.nodes[full as usize].old;
        let now = self.engine.now;
        let link = |peer| Link {
            eager,
            legacy,
            ..Link::new(peer, role, now)
        };
        self.nodes[leaf as usize].relays.push(link(full));
        // A Leaf that returns before the Full noticed its absence replaces its old lease.
        let c = take_link(&mut self.nodes[full as usize].leaves, leaf);
        self.close_conn(c);
        self.nodes[full as usize].leaves.push(link(leaf));
        self.links_changed(leaf);
    }

    /// Drops one lease and promotes the remaining relays in order.
    fn detach(&mut self, leaf: u32, full: u32) {
        let c = take_link(&mut self.nodes[leaf as usize].relays, full);
        self.close_conn(c);
        let c = take_link(&mut self.nodes[full as usize].leaves, leaf);
        self.close_conn(c);
        self.links_changed(leaf);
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
            .relays_wanted(leaf)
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
            let wait = if self.nodes[f as usize].up {
                3 * self.rtt(leaf, f)
            } else {
                DIAL_TIMEOUT
            };
            self.engine.at(start + wait, Kind::Attached, leaf, f, 0);
        }
    }

    /// Charges a handshake, or the unanswered dial when `server` is down.
    pub fn handshake(&mut self, client: u32, server: u32, class: Class) {
        let p = Purpose::Payload;
        if !self.nodes[server as usize].up {
            let bytes = (DEAD_DIAL + 3 * DATAGRAM_OVERHEAD) as f64;
            self.charge(client, server, class, p, 0.0, bytes, true);
            return;
        }
        let (hello, reply) = (HANDSHAKE_CLIENT as f64, HANDSHAKE_SERVER as f64);
        self.transfer(client, server, class, p, hello, 1.0, false);
        self.transfer(server, client, class, p, reply, 1.0, false);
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
        if node.relays.len() >= self.relays_wanted(leaf) {
            return;
        }
        if !self.nodes[full as usize].up {
            self.ensure_relays(leaf);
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
        if self.uses_relays(leaf) {
            self.key_cache_hello(leaf, full);
            self.key_cache_hello(full, leaf);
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
        if !self.nodes[x as usize].up {
            return;
        }
        self.close_wake(x);
        let bounded_leaf = self.uses_relays(x);
        let node = &mut self.nodes[x as usize];
        node.up = false;
        node.churned |= now >= self.warm;
        node.pending = 0;
        let links = std::mem::take(&mut node.links);
        let relays = std::mem::take(&mut node.relays);
        let leaves = std::mem::take(&mut node.leaves);
        node.announce = Default::default();
        for l in links.iter().chain(&relays).chain(&leaves) {
            self.close_conn(l.conn);
        }
        for l in links {
            self.engine
                .at(now + DETECT_SWIM, Kind::LinkDead, l.peer, x, 0);
        }
        for l in relays.into_iter().chain(leaves) {
            let wait = if bounded_leaf || self.uses_relays(l.peer) {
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

    /// Draws a lifecycle delay.
    pub fn exp_us(&mut self, mean_s: f64) -> u64 {
        (self.life.exp(mean_s) * SEC as f64) as u64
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
        node.cpu.reset(now);
        node.uplink.reset(now);
        node.cap.reset(now);
        node.cached = [0; TOPICS];
        node.recent.clear();
        node.wake_missing = missing;
        node.wake_attach = 0;
        self.schedule_sleep(x);
        if self.uses_relays(x) {
            self.ensure_relays(x);
        } else if self.bounded_full(x) {
            for _ in 0..D_TARGET {
                self.dial_mesh(x);
            }
        } else {
            self.ensure_relays(x);
            for _ in 0..LEGACY_MAX.min(self.members.len() - 1) {
                let y = self.members[self.life.below(self.members.len())];
                let t = now + self.life.below((10 * SEC) as usize) as u64 + 2 * self.rtt(x, y);
                self.engine.at(t, Kind::Reconnect, x, y, 0);
            }
        }
        if self.policy.dht && !self.nodes[x as usize].old {
            self.dht_wake_publish(x);
        }
    }

    /// Dials one random Full for the bounded overlay. A dead one costs a dial timeout.
    pub fn dial_mesh(&mut self, x: u32) {
        for _ in 0..16 {
            let y = self.fulls[self.life.below(self.fulls.len())];
            let room = self.nodes[y as usize].links.len() < self.link_cap(y);
            if y != x && room && !self.linked(x, y) {
                self.handshake(x, y, Class::Overlay);
                let now = self.engine.now;
                if self.nodes[y as usize].up {
                    let t = now + 3 * self.rtt(x, y);
                    self.engine.at(t, Kind::Reconnect, x, y, 0);
                } else {
                    self.engine.at(now + DIAL_TIMEOUT, Kind::Reconnect, x, x, 0);
                }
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
                let c = take_link(&mut self.nodes[x as usize].leaves, gone);
                self.close_conn(c);
            }
        }
        if self.nodes[x as usize].relays.iter().any(|l| l.peer == gone)
            && !self.nodes[gone as usize].leaves.iter().any(|l| l.peer == x)
        {
            self.detach(x, gone);
            self.ensure_relays(x);
        }
        if self.linked(x, gone) && !(back && self.linked(gone, x)) {
            let c = take_link(&mut self.nodes[x as usize].links, gone);
            self.close_conn(c);
            self.links_changed(x);
            if self.bounded_full(x)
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
            let tick = self.life.below((60 * SEC) as usize) as u64;
            if tick < supervisor && !self.nodes[x as usize].full {
                self.metrics.redial_ok += 1.0;
                self.metrics.redial_attempts += 1.0;
            }
            self.handshake(x, y, Class::Overlay);
            self.engine
                .at(now + supervisor.min(tick), Kind::Reconnect, x, y, 0);
        } else if self.uses_relays(x) && self.nodes[x as usize].relays.iter().any(|l| l.peer == y) {
            self.detach(x, y);
            let t = now + self.exp_us(5.0);
            self.engine.at(t, Kind::Reconnect, x, x, 0);
        }
    }

    /// Completes a mesh dial. `x == y` asks a node to refill its relays or overlay view.
    fn on_reconnect(&mut self, x: u32, y: u32) {
        if x == y {
            self.ensure_relays(x);
            let node = &self.nodes[x as usize];
            if self.bounded_full(x) && node.up && node.links.len() < D_TARGET {
                self.dial_mesh(x);
            }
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
        let c = take_link(&mut self.nodes[y as usize].links, x);
        self.close_conn(c);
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
        self.life.shuffle(&mut victims);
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
        let mut root: Vec<u32> = (0..self.cfg.n as u32).collect();
        fn find(root: &mut [u32], mut x: u32) -> u32 {
            while root[x as usize] != x {
                root[x as usize] = root[root[x as usize] as usize];
                x = root[x as usize];
            }
            x
        }
        let mut parts = 0i64;
        for &x in &self.members {
            if !settled(&self.nodes[x as usize]) {
                continue;
            }
            parts += 1;
            for l in &self.nodes[x as usize].links {
                if settled(&self.nodes[l.peer as usize]) {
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
                .filter(|n| !n.full && !n.old && settled(n) && n.stall_until <= now)
                .filter(|n| !n.relays.iter().any(|l| self.nodes[l.peer as usize].up))
                .count()
        } else {
            0
        };
        let extra = (parts - 1).max(0) as f64;
        if self.phase_now() != Phase::Healing {
            self.metrics.partitions.add(extra);
            self.metrics.orphan_leaves.add(orphans as f64);
        }
        if now >= self.shock_at
            && self.metrics.heal_us.is_none()
            && now > self.shock_at + DETECT_SWIM
            && extra == 0.0
            && orphans == 0
        {
            self.metrics.heal_us = Some(now - self.shock_at);
        }
    }

    fn on_warmup_end(&mut self) {
        self.sample_load();
        self.accounts.fill(Account::default());
        for n in &mut self.nodes {
            n.churned = !n.up;
        }
        let m = &mut self.metrics;
        m.digest_pulls = 0.0;
        m.degraded = 0.0;
        m.plane_b_evictions = 0;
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
