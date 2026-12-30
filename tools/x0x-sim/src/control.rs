//! Workload schedules, revocation snapshots and sync, per-minute overlay costs,
//! direct messages and the DHT.

use crate::config::{is_revocation, Config, Faults};
use crate::dht::{ALPHA, K};
use crate::engine::Kind;
use crate::frames::*;
use crate::gossip::Probe;
use crate::metrics::{Class, Frame, Purpose};
use crate::quic::Then;
use crate::rng::{mix, Rng};
use crate::sim::{class_of, Phase, Sim, BUDGET, D_TARGET, STANDBY};

pub struct Dm {
    pub src: u32,
    pub dst: u32,
    pub t0: u64,
    pub tries: u32,
    pub done: bool,
    /// The recipient's record is known, or no lookup is needed.
    pub found: bool,
}

const DIRECT_IDLE: u64 = 120 * SEC;
/// Records per node: `IdentitySummary` and `MachineRecord`.
const RECORDS: u32 = 2;
/// A wake counts as unresolved after this long.
const WAKE_LIMIT: u64 = 60 * SEC;
/// Weight of the newest gap in the smoothed time between two samples of a topic.
const GAP_WEIGHT: f64 = 0.125;

/// Publishes per hour of the whole fleet and topic, as an estimate before the run.
fn planned_rates(cfg: &Config) -> [f64; TOPICS] {
    let n = cfg.n as f64;
    let w = &cfg.work;
    let beat = 3_600.0 / HEARTBEAT_S;
    // Reconnects trigger identity re-announces; the 30 to 600 s backoff caps them at about
    // 15 per hour.
    let breaks = if cfg.faults != Faults::Clean || cfg.calibration {
        w.link_breaks
    } else {
        0.0
    };
    let links = (n - 1.0).min(if cfg.policy().bounded { 5.0 } else { 50.0 });
    let mut rates = [0.0; TOPICS];
    rates[IDENT] = (beat + (breaks * links).min(15.0)) * n;
    rates[MACHINE] = (beat + w.machine_extra_per_node) * n;
    rates[CAPS] = (beat + w.caps_request_per_node) * n;
    rates[CAPS_REQ] = w.caps_request_per_node * n;
    rates[CAPS_DIGEST] = beat * n;
    if cfg.policy().lookup {
        rates = [0.0; TOPICS];
    }
    rates[CARDS] = w.cards_per_node * n;
    rates[GROUP] = w.group_network;
    rates[DM_BUS] = w.dm_bus_network;
    rates
}

impl Sim {
    // ---- schedules ----

    /// Chooses the fraction of background floods to simulate per topic. A sampled flood
    /// carries weight `1/p`, so byte totals stay unbiased. Probes and revocation topics are
    /// never sampled.
    pub fn plan_sampling(&mut self) {
        let n = self.cfg.n as f64;
        let (warm, end) = (self.warm as f64, self.end as f64);
        let rates = planned_rates(&self.cfg);
        let active = rates.iter().filter(|r| **r > 0.0).count().max(1) as f64;
        for (topic, rate) in rates.into_iter().enumerate() {
            if rate <= 0.0 {
                continue;
            }
            let per_us = rate / (3_600.0 * SEC as f64);
            let events = per_us * end * n * 14.0;
            // The queues need a sample of every topic before the measured window opens.
            let floor = 1.0 / (0.8 * warm * per_us);
            let p = (self.cfg.event_budget / active / events.max(1.0)).max(floor);
            let p = self.cfg.sample_fraction.unwrap_or(p).min(1.0);
            self.sample_p[topic] = p;
            self.sample_gap[topic] = 1.0 / (per_us * p);
        }
    }

    /// Systematic sampling: returns the weight when this occurrence is simulated.
    fn sample(&mut self, topic: usize) -> Option<f64> {
        self.started[topic][0] += 1.0;
        let p = self.sample_p[topic];
        self.sample_acc[topic] += p;
        if self.sample_acc[topic] < 1.0 {
            return None;
        }
        self.sample_acc[topic] -= 1.0;
        let now = self.engine.now;
        if self.sample_last[topic] != u64::MAX {
            let seen = (now - self.sample_last[topic]) as f64;
            let gap = &mut self.sample_gap[topic];
            *gap += GAP_WEIGHT * (seen - *gap);
        }
        if p < 1.0 {
            self.sample_gap_max = self.sample_gap_max.max(self.sample_gap[topic]);
        }
        self.sample_last[topic] = now;
        Some(1.0 / p)
    }

    pub fn schedule_workload(&mut self) {
        let warm = self.warm;
        let last = self.end.saturating_sub(100 * SEC);
        self.engine.at(warm, Kind::WarmupEnd, 0, 0, 0);
        for m in 0..self.cfg.minutes {
            self.engine.at(m * 60 * SEC, Kind::Minute, 0, 0, 0);
        }
        let hb = (HEARTBEAT_S * SEC as f64) as usize;
        for x in 0..self.cfg.n as u32 {
            // Nodes that start together publish every heartbeat topic together.
            let start = self.cfg.lockstep_s;
            let start = start.map(|s| (self.rng.f64() * s * SEC as f64) as u64);
            if self.broadcasts() {
                for topic in [IDENT, MACHINE, CAPS, CAPS_DIGEST] {
                    let t = start.unwrap_or_else(|| self.rng.below(hb) as u64);
                    self.engine.at(t, Kind::Publish, x, topic as u32, 0);
                }
                // The fallback timer starts with the process.
                let fallback = (SNAPSHOT_FALLBACK_S * SEC as f64) as u64;
                let t = match start {
                    Some(s) => s + fallback,
                    None => self.rng.below(fallback as usize) as u64,
                };
                self.engine.at(t, Kind::Publish, x, REV1 as u32, 0);
                for topic in [CAPS_REQ, MACHINE] {
                    self.publish_later(x, topic, 2);
                }
            }
            self.publish_later(x, CARDS, 2);
            if self.policy.dht {
                let t = self.rng.below((300 * SEC) as usize) as u64;
                self.engine.at(t, Kind::RevSync, x, 0, 0);
                if !self.nodes[x as usize].old {
                    let t = self.rng.below((90 * SEC) as usize) as u64;
                    self.engine.at(t, Kind::DhtRefresh, x, 0, 0);
                }
            }
        }
        for topic in [GROUP, DM_BUS] {
            self.publish_later(0, topic, 3);
        }
        for i in 0..self.cfg.work.app_messages {
            let t = warm + self.spread(i, self.cfg.work.app_messages, last - warm);
            self.engine.at(t, Kind::AppPublish, 0, 0, 0);
        }
        let revs = self.cfg.work.revocations.min(63);
        for i in 0..revs {
            let t = warm + self.spread(i, revs, last - warm);
            self.engine.at(t, Kind::Revoke, i as u32, 0, 0);
        }
        for i in 0..self.cfg.work.direct_messages {
            let t = warm + self.spread(i, self.cfg.work.direct_messages, last - warm);
            self.engine.at(t, Kind::DmStart, u32::MAX, 0, 0);
        }
        if self.policy.dht {
            for i in 0..self.cfg.work.dht_probes {
                let t = warm + self.spread(i, self.cfg.work.dht_probes, last - warm);
                self.engine.at(t, Kind::DhtProbe, i as u32, 0, 0);
            }
        }
        if self.cfg.faults != Faults::Clean {
            self.start_churn();
        }
        if self.shock_at < self.end {
            self.engine.at(self.shock_at, Kind::Shock, 0, 0, 0);
        }
    }

    fn spread(&mut self, i: usize, of: usize, span: u64) -> u64 {
        let slot = span / of.max(1) as u64;
        i as u64 * slot + self.rng.below(slot.max(1) as usize) as u64
    }

    /// Whether the fleet still floods global identity, capabilities and snapshots.
    fn broadcasts(&self) -> bool {
        !self.policy.lookup
    }

    fn rate_per_hour(&self, x: u32, topic: usize) -> f64 {
        let w = &self.cfg.work;
        match topic {
            // P1 #6 negative cache. `[A]` Misses for absent peers repeat; the cache
            // removes them and most re-asks, which leaves 35%.
            CAPS_REQ if self.fixed(x) => w.caps_request_per_node * 0.35,
            CAPS_REQ => w.caps_request_per_node,
            MACHINE => w.machine_extra_per_node,
            CARDS if self.cfg.retire_cards && self.policy.lookup => 0.0,
            CARDS => w.cards_per_node,
            GROUP => w.group_network,
            DM_BUS => w.dm_bus_network,
            _ => 0.0,
        }
    }

    fn publish_later(&mut self, x: u32, topic: usize, mode: u32) {
        let rate = self.rate_per_hour(x, topic);
        if rate > 0.0 {
            let wait = self.rng.exp(3_600.0 / rate) * SEC as f64;
            let t = self.engine.now + wait as u64;
            self.engine.at(t, Kind::Publish, x, topic as u32, mode);
        }
    }

    /// `mode`: 0 periodic, 1 one-off, 2 Poisson per node, 3 Poisson fleet-wide.
    pub fn on_publish(&mut self, x: u32, topic: usize, mode: u32) {
        let now = self.engine.now;
        match mode {
            0 => {
                let every = if is_revocation(topic) {
                    SNAPSHOT_FALLBACK_S
                } else {
                    HEARTBEAT_S
                };
                let t = now + (every * SEC as f64) as u64;
                self.engine.at(t, Kind::Publish, x, topic as u32, 0);
            }
            1 if topic == IDENT => self.nodes[x as usize].reannounce_armed = false,
            2 | 3 => self.publish_later(x, topic, mode),
            _ => {}
        }
        let x = if mode == 3 {
            self.rng.below(self.cfg.n) as u32
        } else {
            x
        };
        if !self.nodes[x as usize].up {
            return;
        }
        if is_revocation(topic) {
            self.publish_snapshot(x);
            return;
        }
        if topic == IDENT {
            let t = now + self.nodes[x as usize].reannounce_s * SEC;
            let node = &mut self.nodes[x as usize];
            node.reannounce_next = node.reannounce_next.max(t);
        }
        if topic == CAPS_REQ {
            // The target answers with a fresh advert; absent targets never do.
            let absent = self.cfg.work.absent_peers;
            let present = self.cfg.n as f64 / (self.cfg.n as f64 + absent);
            let target = self.rng.below(self.cfg.n) as u32;
            if self.rng.chance(present) && self.nodes[target as usize].up {
                let t = now + self.rtt(x, target) + 200 * MS;
                self.engine.at(t, Kind::Publish, target, CAPS as u32, 1);
            }
        }
        if let Some(w) = self.sample(topic) {
            self.start_flood(x, topic, w, Probe::Background, 0, false);
        }
    }

    /// Peer-triggered identity re-announce: 30 s doubling to 600 s, reset every 1,200 s.
    pub fn peer_appeared(&mut self, x: u32) {
        if !self.broadcasts() {
            return;
        }
        let now = self.engine.now;
        let node = &mut self.nodes[x as usize];
        if node.reannounce_armed {
            return;
        }
        if now >= node.reannounce_reset + REANNOUNCE_RESET_S * SEC {
            node.reannounce_reset = now;
            node.reannounce_s = REANNOUNCE_MIN_S;
            node.reannounce_next = node.reannounce_next.min(now + REANNOUNCE_MIN_S * SEC);
        } else {
            node.reannounce_s = (node.reannounce_s * 2).min(REANNOUNCE_MAX_S);
        }
        node.reannounce_armed = true;
        let t = node.reannounce_next.max(now);
        self.engine.at(t, Kind::Publish, x, IDENT as u32, 1);
    }

    // ---- revocations ----

    /// `x` wants to send its revocation set because `peer` connected.
    pub fn queue_snapshot(&mut self, x: u32, peer: u32) {
        if self.broadcasts() {
            let t = self.engine.now + SNAPSHOT_SETTLE;
            self.engine.at(t, Kind::Snapshot, x, peer, 0);
        }
    }

    pub fn on_snapshot(&mut self, x: u32, peer: u32, tries: u32) {
        let now = self.engine.now;
        let node = &mut self.nodes[x as usize];
        if !node.up
            || !node
                .links
                .iter()
                .chain(&node.leaves)
                .any(|l| l.peer == peer)
        {
            return;
        }
        node.snapshot_sent.retain(|s| now < s.1 + SNAPSHOT_COOLDOWN);
        if node.snapshot_sent.iter().any(|s| s.0 == peer) {
            return;
        }
        while node.snapshot_tokens < SNAPSHOT_BURST && now >= node.snapshot_refill + SNAPSHOT_REFILL
        {
            node.snapshot_tokens += 1;
            node.snapshot_refill += SNAPSHOT_REFILL;
        }
        if node.snapshot_tokens == 0 {
            if tries < 3 {
                let t = node.snapshot_refill + SNAPSHOT_REFILL + u64::from(peer % 1_000) * MS;
                self.engine.at(t, Kind::Snapshot, x, peer, tries + 1);
            }
            return;
        }
        if node.snapshot_tokens == SNAPSHOT_BURST {
            node.snapshot_refill = now;
        }
        node.snapshot_tokens -= 1;
        node.snapshot_sent.push((peer, now));
        if !node.full {
            self.metrics.snapshot_rounds += 1.0;
        }
        self.publish_snapshot(x);
    }

    /// Floods the revocation set of `x`. `[C]` `revocation_heartbeat_batches`: an empty
    /// store publishes an empty-set statement.
    pub fn publish_snapshot(&mut self, x: u32) {
        let held = self.nodes[x as usize].revoked;
        for topic in [REV1, REV2, REV3] {
            self.start_flood(x, topic, 1.0, Probe::Background, held, true);
        }
    }

    pub fn on_revoke(&mut self, i: u32) {
        let mut rng = Rng::new(mix(self.cfg.seed ^ 0x4e76_0000 ^ u64::from(i)));
        let x = self.pick_up(&mut rng);
        let bit = 1u64 << i;
        self.issued |= bit;
        self.nodes[x as usize].revoked |= bit;
        self.start_flood(x, REV3, 1.0, Probe::Revocation, bit, false);
        if !self.policy.lookup {
            // Today's three carriers; a Tier 1 marked delta uses one.
            for topic in [REV1, REV2] {
                self.start_flood(x, topic, 1.0, Probe::Background, bit, false);
            }
        }
        if self.policy.dht {
            for a in self.anchors {
                let anchor = &mut self.nodes[a as usize];
                if anchor.up {
                    anchor.revoked |= bit;
                }
            }
        }
    }

    /// `REVOCATION_SYNC` with two relays or neighbours, every 300 s and on attach.
    pub fn on_rev_sync(&mut self, x: u32, periodic: bool) {
        let now = self.engine.now;
        if periodic {
            self.engine.at(now + 300 * SEC, Kind::RevSync, x, 0, 0);
        }
        let node = &self.nodes[x as usize];
        if !node.up || node.old {
            return;
        }
        let peers: Vec<(u32, bool)> = self
            .mesh(x)
            .iter()
            .take(2)
            .map(|l| (l.peer, l.relayed))
            .collect();
        for (p, relayed) in peers {
            let then = Some((Kind::RevSyncAsk, p, x, u32::from(relayed)));
            self.rev_sync_frame(x, p, SMALL_RPC, relayed, then);
        }
    }

    fn rev_sync_frame(&mut self, x: u32, to: u32, bytes: u64, relayed: bool, then: Option<Then>) {
        let (now, class, p) = (self.engine.now, Class::Revocation, Purpose::Repair);
        self.send(now, x, to, class, p, bytes, 1.0, relayed, None, then);
    }

    /// `x` answers with the revocations that `peer` misses.
    pub fn on_rev_sync_ask(&mut self, x: u32, peer: u32, relayed: u32) {
        let node = &self.nodes[x as usize];
        if !node.up {
            return;
        }
        let missing = node.revoked & !self.nodes[peer as usize].revoked;
        let record = self.cfg.topic_frame[REV3] - OUTER_SIG;
        let bytes = SMALL_RPC + u64::from(missing.count_ones()) * record;
        let then = Some((Kind::RevSyncDone, peer, x, 0));
        self.rev_sync_frame(x, peer, bytes, relayed == 1, then);
    }

    pub fn random_up(&mut self) -> u32 {
        let mut rng = self.rng.clone();
        let x = self.pick_up(&mut rng);
        self.rng = rng;
        x
    }

    fn pick_up(&self, rng: &mut Rng) -> u32 {
        for _ in 0..1_000 {
            let x = rng.below(self.cfg.n);
            if self.nodes[x].up && self.nodes[x].settled(self.engine.now) {
                return x as u32;
            }
        }
        0
    }

    pub fn on_app_publish(&mut self) {
        let x = self.random_up();
        self.start_flood(x, APP, 1.0, Probe::App, 0, false);
    }

    // ---- per-minute costs and gauges ----

    pub fn on_minute(&mut self) {
        let now = self.engine.now;
        let faults = self.cfg.faults != Faults::Clean;
        let measured = now >= self.warm;
        self.sample_load();
        for s in &mut self.started {
            *s = [0.0, s[0]];
        }
        let mut seed_load = vec![0u32; self.seeds.len()];
        for x in 0..self.cfg.n as u32 {
            if !self.nodes[x as usize].up {
                continue;
            }
            self.overlay_minute(x);
            if let Some(s) = self.nodes[x as usize].seed_link {
                if !self.nodes[s as usize].up {
                    let i = self.life.below(self.seeds.len());
                    self.nodes[x as usize].seed_link = Some(self.seeds[i]);
                }
                seed_load[s as usize] += 1;
            }
            if measured {
                self.sample_connections(x);
            }
            let node = &self.nodes[x as usize];
            if self.bounded_full(x) && node.links.len() < D_TARGET {
                self.dial_mesh(x);
            }
            if !faults && !self.cfg.calibration {
                continue;
            }
            let p = self.cfg.work.link_breaks / 60.0;
            for i in 0..self.nodes[x as usize].links.len() {
                let peer = self.nodes[x as usize].links[i].peer;
                if peer > x && self.life.chance(p) {
                    let t = now + self.life.below((60 * SEC) as usize) as u64;
                    self.engine.at(t, Kind::Break, x, peer, 0);
                }
            }
            if self.uses_relays(x) {
                for i in 0..self.nodes[x as usize].relays.len() {
                    if self.life.chance(p) {
                        let peer = self.nodes[x as usize].relays[i].peer;
                        let t = now + self.life.below((60 * SEC) as usize) as u64;
                        self.engine.at(t, Kind::Break, x, peer, 0);
                    }
                }
            }
            if faults
                && !self.cfg.calibration
                && !self.nodes[x as usize].full
                && self.life.chance(0.05)
            {
                let t = now + self.life.below((60 * SEC) as usize) as u64;
                let ms = 3_000 + self.life.below(12_000) as u32;
                self.engine.at(t, Kind::Stall, x, ms, 0);
            }
        }
        if self.policy.bounded && measured {
            for (i, load) in seed_load.into_iter().enumerate() {
                let node = &self.nodes[i];
                let total = load as usize + node.links.len() + node.leaves.len();
                self.metrics.seed_inbound.add(total as f64);
            }
        }
        if measured {
            self.on_topology_check();
        }
    }

    /// Whether the 60 s message cache of a topic held anything in the last minute, as a
    /// share. `[C]` A topic with an empty cache sends no anti-entropy digest.
    fn cache_filled(&self, x: u32, topic: usize) -> f64 {
        if self.sample_p[topic] < 1.0 {
            // A sampled topic has too few receipts; its fleet-wide rate has not.
            return 1.0 - (-self.started[topic][1]).exp();
        }
        let last = u64::from(self.nodes[x as usize].cached[topic]);
        let now = self.engine.now / SEC + 1;
        f64::from(u8::from(last != 0 && last + 60 > now))
    }

    /// Keepalives, SWIM, shuffles, beacons, anti-entropy, leases, redials and refused
    /// traffic. These flows are steady and symmetric, so they are charged as rates.
    fn overlay_minute(&mut self, x: u32) {
        let now = self.engine.now;
        // The run can end inside this minute.
        let part = ((self.end - now) as f64 / (60 * SEC) as f64).min(1.0);
        let node = &self.nodes[x as usize];
        let (full, old) = (node.full, node.old);
        let conns = (node.links.len()
            + if self.policy.bounded && !old {
                node.relays.len() + usize::from(node.seed_link.is_some())
            } else {
                0
            }) as f64;
        let attached = node.leaves.iter().filter(|l| self.uses_relays(l.peer));
        let leaves = attached.count() as f64;
        let active = node.leaves.iter().filter(|l| l.role != STANDBY).count() as f64;
        let leases = (node.leaves.len() + node.relays.len().min(2)) as f64;
        let neighbours = self.mesh(x).len() as f64;
        let overlay_member = full || old || !self.policy.bounded;
        // Each message is one datagram that the other end acknowledges.
        let packet = DATAGRAM_OVERHEAD as f64 + ACK_BYTES;
        let keepalive = 60.0 / KEEPALIVE_S * (packet + 1.0);
        let mut app = 0.0;
        let mut wire = conns * keepalive;
        if overlay_member {
            // Probe out + ack back, and the same for the probes this node receives.
            let probes = SWIM_PROBES_PER_S * 60.0 * 2.0;
            let hint = if self.policy.bounded { SGPX_HINT } else { 0 };
            let shuffles = 60.0 / SHUFFLE_S * 2.0;
            let entries = (SHUFFLE_PEERS * (SHUFFLE_ENTRY + hint)) as f64;
            app = probes * SWIM_MSG as f64 + shuffles * entries;
            wire += app + (probes + shuffles) * packet;
        }
        // Class, purpose, then application and wire bytes sent and received.
        let mut charges: Vec<(Class, Purpose, [f64; 4])> =
            vec![(Class::Overlay, Purpose::Payload, [app, wire, app, wire])];
        let mut steady = |class, purpose, count: f64, bytes: u64| {
            let app = count * bytes as f64;
            let packets = count * bytes.div_ceil(DATAGRAM) as f64;
            let wire = app + packets * packet;
            charges.push((class, purpose, [app, wire, app, wire]));
            wire
        };
        let lease = steady(
            Class::Lease,
            Purpose::Push,
            leases * 60.0 / LEASE_RENEW_S,
            SMALL_RPC,
        );
        let mut service = leaves * keepalive;
        let mut beacons = 0.0;
        // `[C]` Step 4 replaces beacons with lookups.
        if !self.policy.lookup {
            steady(Class::Presence, Purpose::Payload, neighbours, BEACON);
            service += steady(Class::Presence, Purpose::Payload, leaves, BEACON);
            beacons = (neighbours + leaves) * BEACON as f64;
        }
        let mut digests = [0.0; TOPICS];
        for (topic, digest) in digests.iter_mut().enumerate() {
            if self.covered(x, topic) || neighbours == 0.0 {
                continue;
            }
            // Two rounds per minute.
            let rounds = 2.0 * self.cache_filled(x, topic);
            if rounds > 0.0 {
                steady(class_of(topic), Purpose::Repair, rounds, ANTI_ENTROPY);
                *digest = rounds * ANTI_ENTROPY as f64;
            }
        }
        // Dead peers in the discovery cache, redialled every 60 s; P0 #3 backs off to 1 h.
        let absent = self.cfg.work.absent_peers * self.cfg.n as f64 / 45.0;
        let dials = if self.policy.bounded && !old {
            0.0
        } else if self.fixed(x) {
            absent.min(50.0) / 60.0
        } else {
            absent.min(50.0)
        };
        if self.nodes[x as usize].links.len() < 50 || !self.fixed(x) {
            if !full {
                self.metrics.redial_attempts += dials * part;
            }
            let tx = dials * (DEAD_DIAL + 3 * DATAGRAM_OVERHEAD) as f64;
            charges.push((Class::Overlay, Purpose::Payload, [0.0, tx, 0.0, 0.0]));
        }
        if self.policy.dht && full && !old {
            // Hourly bucket refresh: log2(F) FIND_NODE, as client and as server.
            let per_hour = (self.fulls.len().max(2) as f64).log2();
            let rpc =
                (HANDSHAKE_CLIENT + HANDSHAKE_SERVER + SMALL_RPC + K as u64 * SGPX_HINT) as f64;
            let bytes = per_hour / 60.0 * rpc;
            charges.push((Class::Dht, Purpose::Payload, [bytes; 4]));
        }
        // P1 #8 makes refusals sticky (`[A]` 10% left); the Step 1 role bit stops them.
        let refused = match (full, self.policy.suppress_app && !old, self.fixed(x)) {
            (true, _, _) | (_, true, _) => 0.0,
            (_, _, true) => 0.1,
            _ => 1.0,
        };
        let refused = refused * self.cfg.work.refused_rx_per_s * 60.0;
        charges.push((
            Class::Refused,
            Purpose::Payload,
            [0.0, 0.0, refused, refused],
        ));
        let held = self.nodes[x as usize].leaves.len() as f64;
        let acc = &mut self.accounts[x as usize];
        acc.minutes += part;
        acc.lease_minutes += held * part;
        acc.active_lease_minutes += active * part;
        acc.tx[Class::Overlay as usize][0] += leaves * keepalive * part;
        acc.rx[Class::Overlay as usize][0] += leaves * keepalive * part;
        let mut sent = leaves * keepalive;
        for (class, purpose, [app_tx, tx, app_rx, rx]) in charges {
            let (c, p) = (class as usize, purpose as usize);
            acc.app_tx[c][p] += app_tx * part;
            acc.tx[c][p] += tx * part;
            acc.app_rx[c][p] += app_rx * part;
            acc.rx[c][p] += rx * part;
            sent += tx;
        }
        for (topic, digest) in digests.into_iter().enumerate() {
            acc.frames[topic][Frame::AntiEntropy as usize] += digest * part;
        }
        if full && self.policy.suppress_app {
            acc.leaf_service += 2.0 * (service + lease) * part;
        }
        let work = self.airtime(sent * part);
        let node = &mut self.nodes[x as usize];
        node.uplink.note(work);
        node.cap.hold(now, beacons * part);
    }

    fn sample_connections(&mut self, x: u32) {
        let now = self.engine.now;
        if self.policy.bounded && self.nodes[x as usize].old {
            return;
        }
        let held = self.mesh(x).len();
        let node = &mut self.nodes[x as usize];
        node.direct.retain(|&t| t > now);
        let direct = node.direct.len() as f64;
        let m = &mut self.metrics;
        if node.full {
            m.plane_a_full.add(node.links.len() as f64);
            m.plane_b_full.add(direct);
            m.plane_c.add(f64::from(u8::from(node.seed_link.is_some())));
            m.plane_d.add(node.leaves.len() as f64);
        } else {
            m.plane_a_leaf.add(held as f64);
            m.plane_b_leaf.add(direct);
        }
    }

    // ---- Plane B ----

    /// Records a short-lived direct connection, evicting the oldest over budget.
    fn open_direct(&mut self, x: u32) {
        let now = self.engine.now;
        let node = &mut self.nodes[x as usize];
        let max = if node.full { 32 } else { 16 };
        node.direct.retain(|&t| t > now);
        if node.direct.len() >= max {
            node.direct.remove(0);
            self.metrics.plane_b_evictions += 1;
        }
        node.direct.push(now + DIRECT_IDLE);
    }

    pub fn on_dm_start(&mut self, id: u32) {
        let now = self.engine.now;
        let id = if id == u32::MAX {
            let src = self.random_up();
            let mut dst = self.random_up();
            if dst == src {
                dst = (src + 1) % self.cfg.n as u32;
            }
            self.dms.push(Dm {
                src,
                dst,
                t0: now,
                tries: 0,
                done: false,
                found: !self.policy.lookup,
            });
            self.dms.len() as u32 - 1
        } else {
            id
        };
        let dm = &mut self.dms[id as usize];
        let (src, dst) = (dm.src, dm.dst);
        dm.tries += 1;
        let (tries, found) = (dm.tries, dm.found);
        if dm.done {
            return;
        }
        if now > dm.t0 + BUDGET {
            // A lost DM counts only when both ends stayed online for the 30 s budget.
            dm.done = true;
            let t0 = dm.t0;
            let online = |x: u32| {
                let n = &self.nodes[x as usize];
                n.up && n.since <= t0
            };
            if online(src) && online(dst) {
                self.note_dm(t0, false);
            }
            return;
        }
        if !self.nodes[src as usize].up {
            dm.done = true;
            return;
        }
        let existing = self
            .mesh(src)
            .iter()
            .chain(&self.nodes[src as usize].leaves)
            .find(|l| l.peer == dst)
            .map(|l| l.relayed);
        let mut start = now.max(self.nodes[src as usize].stall_until);
        // Unacknowledged sends repeat with backoff inside the 30 s budget.
        let backoff = (2 * SEC) << tries.min(3);
        let relayed = if let Some(relayed) = existing {
            relayed
        } else {
            if !found {
                let record = self.dht_lookup(src, dst, Threat::None);
                start += record.latency;
                // `dst` stands in for the contacted Fulls; the split is even.
                let half = record.bytes / 2.0;
                self.charge_pair(src, dst, Class::Dm, Purpose::Payload, half, 1.0);
                self.charge_pair(dst, src, Class::Dm, Purpose::Payload, half, 1.0);
                if !record.ok {
                    self.engine.at(start + backoff, Kind::DmStart, id, 0, 0);
                    return;
                }
                self.dms[id as usize].found = true;
            }
            let relayed = !self.rng.chance(self.direct_odds(src, dst));
            self.handshake(src, dst, Class::Dm);
            self.open_direct(src);
            self.open_direct(dst);
            // Failed traversal costs a probing second before the relay takes over.
            start += 2 * self.path_rtt(src, dst, relayed) + if relayed { SEC } else { 0 };
            relayed
        };
        let p = Purpose::Payload;
        let then = Some((Kind::DmArrive, id, 0, 0));
        let class = Class::Dm;
        self.send(
            start, src, dst, class, p, DM_FRAME, 1.0, relayed, None, then,
        );
        self.engine
            .at(now.max(start) + backoff, Kind::DmStart, id, 0, 0);
    }

    fn note_dm(&mut self, t0: u64, ok: bool) {
        self.metrics.dm_delivery.add(ok);
        let phase = match self.phase(t0) {
            Phase::Before => &mut self.metrics.dm_delivery_before,
            Phase::Healing => &mut self.metrics.dm_delivery_healing,
            Phase::After => &mut self.metrics.dm_delivery_after,
        };
        phase.add(ok);
    }

    pub fn on_dm_arrive(&mut self, id: u32) {
        let now = self.engine.now;
        let dm = &mut self.dms[id as usize];
        let (src, dst, t0) = (dm.src, dm.dst, dm.t0);
        if dm.done || !self.nodes[dst as usize].up || now > t0 + BUDGET {
            return;
        }
        dm.done = true;
        self.note_dm(t0, true);
        self.metrics.dm_latency.add(now - t0);
        let p = Purpose::Payload;
        self.charge_pair(dst, src, Class::Dm, p, SMALL_RPC as f64, 1.0);
    }

    /// Accounts for a wake that ends without the whole revocation set.
    pub fn close_wake(&mut self, x: u32) {
        let now = self.engine.now;
        let node = &mut self.nodes[x as usize];
        if node.wake_missing == 0 {
            return;
        }
        node.wake_missing = 0;
        if node.since + WAKE_LIMIT > now {
            self.metrics.rev_waking_short += 1;
            return;
        }
        // The real latency is longer; leaving it out would hide the slowest cases.
        let waited = now - node.wake_start();
        self.metrics.rev_waking.add(waited);
        self.metrics.rev_waking_open += 1;
    }

    pub fn finish_control(&mut self) {
        self.engine.now = self.end;
        for x in 0..self.cfg.n as u32 {
            if self.nodes[x as usize].up {
                self.close_wake(x);
            }
        }
        self.sample_load();
    }

    // ---- DHT ----

    /// Keys per node: one `dht_key` holds both record kinds as subkeys.
    fn record_keys(&self) -> u32 {
        if self.cfg.split_subjects {
            RECORDS
        } else {
            1
        }
    }

    fn record_key(&self, x: u32, key: u32) -> u64 {
        mix(0xd47 ^ (u64::from(x) << 8) ^ u64::from(key))
    }

    /// One paced step of the hourly refresh: `RECORD_HAVE` for one key to one holder.
    pub fn on_dht_refresh(&mut self, x: u32, step: u32) {
        let steps = self.record_keys() * K as u32;
        let have = RECORD_HAVE * u64::from(RECORDS / self.record_keys());
        let every = 3_600 * SEC / u64::from(steps);
        self.engine.at(
            self.engine.now + every,
            Kind::DhtRefresh,
            x,
            (step + 1) % steps,
            0,
        );
        if !self.nodes[x as usize].up {
            return;
        }
        let holders = self.ring.closest(self.record_key(x, step / K as u32), K);
        let Some(&h) = holders.get(step as usize % K) else {
            return;
        };
        if h == x {
            return;
        }
        let via = self.nodes[x as usize].relays.first().map(|l| l.peer);
        let dialer = match via {
            Some(r) if self.cfg.dht_via_relay && self.policy.bounded => {
                self.charge_pair(x, r, Class::Dht, Purpose::Payload, have as f64, 1.0);
                self.charge_pair(r, x, Class::Dht, Purpose::Payload, SMALL_RPC as f64, 1.0);
                r
            }
            _ => x,
        };
        self.dht_rpc(dialer, h, have, SMALL_RPC);
    }

    /// Charges one RPC, with a Plane B handshake when no link exists.
    fn dht_rpc(&mut self, from: u32, to: u32, request: u64, reply: u64) {
        if from == to {
            return;
        }
        if !self.mesh(from).iter().any(|l| l.peer == to) {
            self.handshake(from, to, Class::Dht);
            if !self.nodes[to as usize].up {
                return;
            }
            self.open_direct(from);
            self.open_direct(to);
        }
        let p = Purpose::Payload;
        self.charge_pair(from, to, Class::Dht, p, request as f64, 1.0);
        if self.nodes[to as usize].up {
            self.charge_pair(to, from, Class::Dht, p, reply as f64, 1.0);
        }
    }

    /// `[A]` A quarter of wakes come up on a new address and republish both records.
    pub fn dht_wake_publish(&mut self, x: u32) {
        if !self.rng.chance(0.25) {
            return;
        }
        for key in 0..self.record_keys() {
            let bytes = match (self.cfg.split_subjects, key) {
                (false, _) => IDENTITY_SUMMARY + MACHINE_RECORD,
                (true, 0) => IDENTITY_SUMMARY,
                (true, _) => MACHINE_RECORD,
            };
            for h in self.ring.closest(self.record_key(x, key), K) {
                self.dht_rpc(x, h, bytes, SMALL_RPC);
            }
        }
    }

    pub fn on_dht_probe(&mut self, i: u32) {
        let holds_all = |a: &u32| {
            let anchor = &self.nodes[*a as usize];
            anchor.up && self.issued & !anchor.revoked == 0
        };
        let anchored = self.anchors.iter().any(holds_all);
        let q = self.random_up();
        let subject = self.rng.below(self.cfg.n) as u32;
        let clean = self.dht_lookup(q, subject, Threat::None);
        if self.phase_now() == Phase::Healing {
            self.metrics.dht_healing.add(clean.ok);
            return;
        }
        self.metrics.dht_anchor_revocations.add(anchored);
        self.metrics.dht_clean.add(clean.ok);
        self.metrics.dht_fallback_clean.add(clean.fallback);
        if clean.ok {
            self.metrics.dht_latency.add(clean.latency);
        }
        self.metrics.dht_lookup_bytes.add(clean.bytes);
        let sybil = self.dht_lookup(q, subject, Threat::Sybil);
        self.metrics.dht_sybil.add(sybil.ok);
        self.metrics.dht_fallback_sybil.add(sybil.fallback);
        if i.is_multiple_of(4) {
            let hit = self.dht_lookup(q, subject, Threat::Targeted);
            self.metrics.dht_targeted.add(hit.ok);
            self.metrics.dht_fallback_targeted.add(hit.fallback);
        }
    }

    /// Iterative Kademlia lookup over two independent paths, then the pinned anchors.
    /// It runs inside one event: node liveness is read at the start of the lookup.
    pub fn dht_lookup(&mut self, q: u32, subject: u32, threat: Threat) -> Lookup {
        let key = self.record_key(subject, 0);
        let salt = mix(u64::from(subject) ^ 0x51b1);
        let hostile = |x: u32| threat != Threat::None && mix(salt ^ u64::from(x)).is_multiple_of(5);
        // Ground ids can fill the k-set up to two holders per /24; `[A]` 16 Sybils per /24.
        let sybils = self.fulls.len() / 5;
        let captured = if threat == Threat::Targeted {
            (2 * sybils.div_ceil(16)).min(K).min(sybils)
        } else {
            0
        };
        let mut out = Lookup {
            ok: false,
            fallback: false,
            latency: 0,
            bytes: 0.0,
        };
        let rpc = (HANDSHAKE_CLIENT + HANDSHAKE_SERVER + SMALL_RPC) as f64;
        let holders = self.ring.closest(key, K);
        let mut best: Option<u64> = None;
        for _path in 0..2 {
            let mut bits = 0;
            let mut elapsed = 0;
            let mut alive = true;
            let mut timeouts = 0;
            for _round in 0..40 {
                let mut range = self.ring.prefix(key, bits + 1);
                while range.1 - range.0 < K && bits > 0 {
                    bits -= 1;
                    range = self.ring.prefix(key, bits + 1);
                }
                if range.1 - range.0 < K {
                    break;
                }
                // Alpha contacts in parallel; the fastest honest reply moves the search.
                let mut round: Option<(u64, u32)> = None;
                for _ in 0..ALPHA {
                    let c = self.ring.pick(range, &mut self.rng);
                    out.bytes += rpc + (K as u64 * SGPX_HINT) as f64;
                    if self.nodes[c as usize].up && !hostile(c) {
                        let t = 3 * self.rtt(q, c);
                        if round.is_none_or(|r| t < r.0) {
                            round = Some((t, c));
                        }
                    }
                }
                let Some((t, c)) = round else {
                    elapsed += 1_500 * MS;
                    timeouts += 1;
                    if timeouts < 3 {
                        continue;
                    }
                    alive = false;
                    break;
                };
                elapsed += t;
                let id = self.ring_id(c);
                let shared = (id ^ key).leading_zeros();
                let next = self.ring.prefix(key, shared + 1);
                if next.1 - next.0 < K {
                    break;
                }
                bits = shared.max(bits + 1);
            }
            if !alive {
                out.latency = out.latency.max(elapsed);
                continue;
            }
            let mut fetch: Option<u64> = None;
            let mut waves = 0;
            for group in holders[captured.min(holders.len())..].chunks(ALPHA) {
                for &h in group {
                    out.bytes += rpc + IDENTITY_SUMMARY as f64;
                    if self.nodes[h as usize].up && !hostile(h) {
                        let t = 3 * self.rtt(q, h);
                        fetch = Some(fetch.map_or(t, |f| f.min(t)));
                    }
                }
                if fetch.is_some() {
                    break;
                }
                waves += 1;
            }
            let total = elapsed + waves * 1_500 * MS + fetch.unwrap_or(0);
            match fetch {
                Some(_) => best = Some(best.map_or(total, |b| b.min(total))),
                None => out.latency = out.latency.max(total),
            }
        }
        if let Some(t) = best {
            out.ok = true;
            out.latency = t;
            return out;
        }
        out.fallback = true;
        for a in self.anchors {
            out.bytes += rpc + IDENTITY_SUMMARY as f64;
            if self.nodes[a as usize].up {
                out.ok = true;
                out.latency += 3 * self.rtt(q, a);
                break;
            }
            out.latency += 1_500 * MS;
        }
        out
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Threat {
    None,
    /// 20% of Fulls withhold records.
    Sybil,
    /// The same Sybils also grind ids next to the subject.
    Targeted,
}

pub struct Lookup {
    pub ok: bool,
    pub fallback: bool,
    pub latency: u64,
    pub bytes: f64,
}
