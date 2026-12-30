//! Workload schedules, revocation snapshots and sync, per-minute overlay costs,
//! direct messages and the DHT.

use crate::config::{is_discovery, is_revocation, Faults};
use crate::dht::{ALPHA, K};
use crate::engine::Kind;
use crate::frames::*;
use crate::gossip::Probe;
use crate::metrics::{Class, Purpose};
use crate::rng::mix;
use crate::sim::{class_of, Sim, D_TARGET};

pub struct Dm {
    pub src: u32,
    pub dst: u32,
    pub t0: u64,
    pub tries: u32,
    pub done: bool,
}

const DIRECT_IDLE: u64 = 120 * SEC;
/// Records per node: `IdentitySummary` and `MachineRecord`.
const RECORDS: u32 = 2;

impl Sim {
    // ---- schedules ----

    /// Chooses the fraction of background floods to simulate per topic. A sampled
    /// flood carries weight `1/p`, so byte totals stay unbiased. Probes are never sampled.
    pub fn plan_sampling(&mut self) {
        let n = self.cfg.n as f64;
        let hours = self.cfg.minutes as f64 / 60.0;
        let w = &self.cfg.work;
        let rates = [
            24.0 * n,
            (6.0 + w.machine_extra_per_node) * n,
            (6.0 + w.caps_request_per_node) * n,
            w.caps_request_per_node * n,
            6.0 * n,
            12.0 * n,
            12.0 * n,
            12.0 * n,
            w.cards_per_node * n,
            w.group_network,
            0.0,
            w.dm_bus_network,
        ];
        for (p, rate) in self.sample_p.iter_mut().zip(rates) {
            let events = rate * hours * n * 14.0;
            *p = (self.cfg.event_budget / 11.0 / events.max(1.0)).min(1.0);
        }
    }

    /// Systematic sampling: returns the weight when this occurrence is simulated.
    fn sample(&mut self, topic: usize) -> Option<f64> {
        self.sample_acc[topic] += self.sample_p[topic];
        if self.sample_acc[topic] < 1.0 {
            return None;
        }
        self.sample_acc[topic] -= 1.0;
        Some(1.0 / self.sample_p[topic])
    }

    pub fn schedule_workload(&mut self) {
        let warm = self.cfg.warmup_minutes * 60 * SEC;
        let last = self.end.saturating_sub(100 * SEC);
        self.engine.at(warm, Kind::WarmupEnd, 0, 0, 0);
        for m in 0..self.cfg.minutes {
            self.engine.at(m * 60 * SEC, Kind::Minute, 0, 0, 0);
        }
        let hb = (HEARTBEAT_S * SEC as f64) as usize;
        for x in 0..self.cfg.n as u32 {
            if self.broadcasts() {
                for topic in [IDENT, MACHINE, CAPS, CAPS_DIGEST] {
                    let t = self.rng.below(hb) as u64;
                    self.engine.at(t, Kind::Publish, x, topic as u32, 0);
                }
                let fallback = (SNAPSHOT_FALLBACK_S * SEC as f64) as usize;
                let t = self.rng.below(fallback) as u64;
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
            let t = self.engine.now + self.exp_us(3_600.0 / rate);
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
        self.metrics.snapshot_rounds += 1.0;
        // The flood below may be sampled away, so the target's copy travels on its own.
        let t = now + self.rtt(x, peer) / 2;
        self.engine.at(t, Kind::SnapshotDirect, x, peer, 0);
        self.publish_snapshot(x);
    }

    fn publish_snapshot(&mut self, x: u32) {
        let held = self.nodes[x as usize].revoked;
        for topic in [REV1, REV2, REV3] {
            if let Some(w) = self.sample(topic) {
                self.start_flood(x, topic, w, Probe::Background, held, true);
            }
        }
    }

    pub fn on_revoke(&mut self, i: u32) {
        let x = self.random_up();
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
                self.nodes[a as usize].revoked |= bit;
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
        let class = Class::Revocation;
        for (p, relayed) in peers {
            let request = self.send(now, x, p, class, Purpose::Repair, SMALL_RPC, 1.0, relayed);
            let Some(at) = request else { continue };
            let missing = self.nodes[p as usize].revoked & !self.nodes[x as usize].revoked;
            let bytes =
                SMALL_RPC + u64::from(missing.count_ones()) * (TOPIC_FRAME[REV3] - OUTER_SIG);
            if let Some(t) = self.send(at, p, x, class, Purpose::Repair, bytes, 1.0, relayed) {
                self.engine.at(t, Kind::RevSyncDone, x, p, 0);
            }
        }
    }

    pub fn random_up(&mut self) -> u32 {
        let settled = |s: &Self, x: u32| {
            let n = &s.nodes[x as usize];
            n.up && n.settled(s.engine.now)
        };
        for _ in 0..1_000 {
            let x = self.rng.below(self.cfg.n) as u32;
            if settled(self, x) {
                return x;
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
        let minute = now / (60 * SEC);
        let faults = self.cfg.faults != Faults::Clean;
        let measured = minute >= self.cfg.warmup_minutes;
        let mut seed_load = vec![0u32; self.seeds.len()];
        for x in 0..self.cfg.n as u32 {
            if !self.nodes[x as usize].up {
                continue;
            }
            self.overlay_minute(x);
            if let Some(s) = self.nodes[x as usize].seed_link {
                seed_load[s as usize] += 1;
            }
            if measured {
                self.sample_connections(x);
            }
            let node = &self.nodes[x as usize];
            if self.policy.bounded && node.full && node.links.len() < D_TARGET {
                self.dial_mesh(x);
            }
            if !faults && !self.cfg.calibration {
                continue;
            }
            let p = self.cfg.work.link_breaks / 60.0;
            for i in 0..self.nodes[x as usize].links.len() {
                let peer = self.nodes[x as usize].links[i].peer;
                if peer > x && self.rng.chance(p) {
                    let t = now + self.rng.below((60 * SEC) as usize) as u64;
                    self.engine.at(t, Kind::Break, x, peer, 0);
                }
            }
            if self.policy.bounded {
                for i in 0..self.nodes[x as usize].relays.len() {
                    if self.rng.chance(p) {
                        let peer = self.nodes[x as usize].relays[i].peer;
                        let t = now + self.rng.below((60 * SEC) as usize) as u64;
                        self.engine.at(t, Kind::Break, x, peer, 0);
                    }
                }
            }
            if faults
                && !self.cfg.calibration
                && !self.nodes[x as usize].full
                && self.rng.chance(0.05)
            {
                let t = now + self.rng.below((60 * SEC) as usize) as u64;
                let ms = 3_000 + self.rng.below(12_000) as u32;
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

    /// Keepalives, SWIM, shuffles, anti-entropy, leases, redials and refused traffic.
    /// These flows are steady and symmetric, so they are charged as rates.
    fn overlay_minute(&mut self, x: u32) {
        let node = &self.nodes[x as usize];
        let (full, old) = (node.full, node.old);
        let conns = (node.links.len()
            + if self.policy.bounded {
                node.relays.len() + usize::from(node.seed_link.is_some())
            } else {
                0
            }) as f64;
        let leaves = if self.policy.bounded {
            node.leaves.len() as f64
        } else {
            0.0
        };
        let leases = (node.leaves.len() + node.relays.len().min(2)) as f64;
        let overlay_member = full || !self.policy.bounded;
        let ping = (DATAGRAM_OVERHEAD + 1) as f64;
        let keepalive = 60.0 / KEEPALIVE_S * ping;
        let mut both = conns * keepalive;
        if overlay_member {
            // Probe out + ack back, and the same for the probes this node receives.
            both += SWIM_PROBES_PER_S * 60.0 * 2.0 * (SWIM_MSG + DATAGRAM_OVERHEAD) as f64;
            let hint = if self.policy.bounded { SGPX_HINT } else { 0 };
            let shuffle = SHUFFLE_PEERS * (SHUFFLE_ENTRY + hint) + DATAGRAM_OVERHEAD;
            both += 60.0 / SHUFFLE_S * 2.0 * shuffle as f64;
        }
        let mut charges: Vec<(Class, Purpose, f64, f64)> =
            vec![(Class::Overlay, Purpose::Payload, both, both)];
        let service = leaves * keepalive;
        let lease = leases * 60.0 / LEASE_RENEW_S * (SMALL_RPC + DATAGRAM_OVERHEAD) as f64;
        for topic in 0..TOPICS {
            let retired = self.policy.lookup && is_discovery(topic) && topic != REV3;
            if retired || self.covered(x, topic) || self.mesh(x).is_empty() {
                continue;
            }
            if matches!(topic, APP | DM_BUS) && !self.cfg.calibration {
                continue;
            }
            let ae = 2.0 * (ANTI_ENTROPY + DATAGRAM_OVERHEAD) as f64;
            charges.push((class_of(topic), Purpose::Repair, ae, ae));
        }
        // Dead peers in the discovery cache, redialled every 60 s; P0 #3 backs off to 1 h.
        let absent = self.cfg.work.absent_peers * self.cfg.n as f64 / 45.0;
        let dials = if self.policy.bounded {
            0.0
        } else if self.fixed(x) {
            absent.min(50.0) / 60.0
        } else {
            absent.min(50.0)
        };
        if self.nodes[x as usize].links.len() < 50 || !self.fixed(x) {
            self.metrics.redial_attempts += dials;
            let tx = dials * (DEAD_DIAL + 3 * DATAGRAM_OVERHEAD) as f64;
            charges.push((Class::Overlay, Purpose::Payload, tx, 0.0));
        }
        if self.policy.dht && full && !old {
            // Hourly bucket refresh: log2(F) FIND_NODE, as client and as server.
            let per_hour = (self.fulls.len().max(2) as f64).log2();
            let rpc =
                (HANDSHAKE_CLIENT + HANDSHAKE_SERVER + SMALL_RPC + K as u64 * SGPX_HINT) as f64;
            let bytes = per_hour / 60.0 * rpc;
            charges.push((Class::Dht, Purpose::Payload, bytes, bytes));
        }
        // P1 #8 makes refusals sticky (`[A]` 10% left); the Step 1 role bit stops them.
        let refused = match (full, self.policy.suppress_app && !old, self.fixed(x)) {
            (true, _, _) | (_, true, _) => 0.0,
            (_, _, true) => 0.1,
            _ => 1.0,
        };
        let refused = refused * self.cfg.work.refused_rx_per_s * 60.0;
        charges.push((Class::Refused, Purpose::Payload, 0.0, refused));
        let acc = &mut self.accounts[x as usize];
        for (class, purpose, tx, rx) in charges {
            acc.tx[class as usize][purpose as usize] += tx;
            acc.rx[class as usize][purpose as usize] += rx;
        }
        for dir in [&mut acc.tx, &mut acc.rx] {
            dir[Class::Overlay as usize][0] += service;
            dir[Class::Lease as usize][Purpose::Push as usize] += lease;
        }
        if full && self.policy.suppress_app {
            acc.leaf_service += 2.0 * (service + lease);
        }
    }

    fn sample_connections(&mut self, x: u32) {
        let now = self.engine.now;
        let bounded = self.policy.bounded;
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
            let held = if bounded {
                node.relays.len()
            } else {
                node.links.len()
            };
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
            });
            self.dms.len() as u32 - 1
        } else {
            id
        };
        let dm = &mut self.dms[id as usize];
        let (src, dst) = (dm.src, dm.dst);
        dm.tries += 1;
        let tries = dm.tries;
        if dm.done {
            return;
        }
        if now > dm.t0 + 30 * SEC {
            // A lost DM counts only when both ends stayed online for the 30 s budget.
            dm.done = true;
            let t0 = dm.t0;
            let online = |x: u32| {
                let n = &self.nodes[x as usize];
                n.up && n.since <= t0
            };
            if online(src) && online(dst) {
                self.metrics.dm_delivery.add(false);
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
        let relayed = if let Some(relayed) = existing {
            relayed
        } else {
            if self.policy.lookup && tries == 1 {
                let found = self.dht_lookup(src, dst, Threat::None);
                start += found.latency;
                // `dst` stands in for the contacted Fulls; the split is even.
                let half = found.bytes / 2.0;
                self.charge_pair(src, dst, Class::Dm, Purpose::Payload, half, 1.0);
                self.charge_pair(dst, src, Class::Dm, Purpose::Payload, half, 1.0);
            }
            let relayed = self.needs_relay(src, dst);
            self.handshake(src, dst, Class::Dm);
            self.open_direct(src);
            self.open_direct(dst);
            // Failed traversal costs a probing second before the relay takes over.
            start += 2 * self.path_rtt(src, dst, relayed) + if relayed { SEC } else { 0 };
            relayed
        };
        let p = Purpose::Payload;
        if let Some(at) = self.send(start, src, dst, Class::Dm, p, DM_FRAME, 1.0, relayed) {
            self.engine.at(at, Kind::DmArrive, id, 0, 0);
        }
        // Unacknowledged sends repeat with backoff inside the 30 s budget.
        let retry = now.max(start) + ((2 * SEC) << tries.min(3));
        self.engine.at(retry, Kind::DmStart, id, 0, 0);
    }

    pub fn on_dm_arrive(&mut self, id: u32) {
        let now = self.engine.now;
        let dm = &mut self.dms[id as usize];
        let (src, dst, t0) = (dm.src, dm.dst, dm.t0);
        if dm.done || !self.nodes[dst as usize].up || now > t0 + 30 * SEC {
            return;
        }
        dm.done = true;
        self.metrics.dm_delivery.add(true);
        self.metrics.dm_latency.add(now - t0);
        let p = Purpose::Payload;
        self.charge_pair(dst, src, Class::Dm, p, SMALL_RPC as f64, 1.0);
    }

    /// Counts nodes that have been awake for 60 s and still miss a revocation.
    pub fn finish_control(&mut self) {
        self.metrics.rev_waking_open = self
            .nodes
            .iter()
            .filter(|n| n.up && n.wake_missing != 0 && n.since + 60 * SEC <= self.end)
            .count() as u64;
    }

    // ---- DHT ----

    fn record_key(&self, x: u32, record: u32) -> u64 {
        mix(0xd47 ^ (u64::from(x) << 8) ^ u64::from(record))
    }

    /// One paced step of the hourly refresh: `RECORD_HAVE` for one record to one holder.
    pub fn on_dht_refresh(&mut self, x: u32, step: u32) {
        let steps = RECORDS * K as u32;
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
                self.charge_pair(x, r, Class::Dht, Purpose::Payload, RECORD_HAVE as f64, 1.0);
                self.charge_pair(r, x, Class::Dht, Purpose::Payload, SMALL_RPC as f64, 1.0);
                r
            }
            _ => x,
        };
        self.dht_rpc(dialer, h, RECORD_HAVE, SMALL_RPC);
    }

    /// Charges one RPC, with a Plane B handshake when no link exists.
    fn dht_rpc(&mut self, from: u32, to: u32, request: u64, reply: u64) {
        if from == to {
            return;
        }
        if !self.mesh(from).iter().any(|l| l.peer == to) {
            self.handshake(from, to, Class::Dht);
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
        for (record, bytes) in [(0, IDENTITY_SUMMARY), (1, MACHINE_RECORD)] {
            for h in self.ring.closest(self.record_key(x, record), K) {
                self.dht_rpc(x, h, bytes, SMALL_RPC);
            }
        }
    }

    pub fn on_dht_probe(&mut self, i: u32) {
        // The lookup gates describe a churning fleet, not the minutes after a mass crash.
        if self.engine.now >= self.shock_at {
            return;
        }
        let q = self.random_up();
        let subject = self.rng.below(self.cfg.n) as u32;
        let clean = self.dht_lookup(q, subject, Threat::None);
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
