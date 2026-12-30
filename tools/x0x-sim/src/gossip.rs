//! PlumTree floods and leaf delivery (relay push, digest, pull, LightPush).

use crate::config::{is_discovery, is_revocation, SingleSig};
use crate::engine::Kind;
use crate::frames::*;
use crate::metrics::Purpose;
use crate::sim::{class_of, Sim, BACKUP, STANDBY};

const SEEN: u8 = 1;
const PENDING: u8 = 2;
/// Holds a copy that still carries the origin's outer signature.
const SIGNED: u8 = 4;
const LATE: u8 = 8;
/// Tags the sender of a payload event whose outer signature was dropped.
const STRIPPED: u32 = 1 << 31;
/// Tags the peer of a `GraftTimer` event armed for a fallback advertiser.
const FALLBACK: u32 = 1 << 31;
const NIL: u32 = u32::MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Probe {
    Background,
    App,
    /// Latency-tracked revocation with its bit in `Node::revoked`.
    Revocation,
}

pub struct Flood {
    pub topic: usize,
    pub weight: f64,
    pub origin: u32,
    pub t0: u64,
    pub probe: Probe,
    /// Revocations carried, for revocation topics.
    pub carries: u64,
    pub snapshot: bool,
    state: Vec<u8>,
    /// Head of the per-node fallback advertiser list in `fallback`.
    head: Vec<u32>,
    fallback: Vec<(u32, u32)>,
    open: bool,
    copies: [f64; 2],
    first: [f64; 2],
}

impl Sim {
    /// Starts a flood at `origin`. The caller has already applied sampling.
    pub fn start_flood(
        &mut self,
        origin: u32,
        topic: usize,
        weight: f64,
        probe: Probe,
        carries: u64,
        snapshot: bool,
    ) {
        let now = self.engine.now;
        let n = self.cfg.n;
        let (mut state, mut head) = self.pool.pop().unwrap_or_default();
        state.clear();
        state.resize(n, 0);
        head.clear();
        head.resize(n, NIL);
        state[origin as usize] = SEEN | SIGNED;
        let m = self.floods.len() as u32;
        self.floods.push(Flood {
            topic,
            weight,
            origin,
            t0: now,
            probe,
            carries,
            snapshot,
            state,
            head,
            fallback: Vec::new(),
            open: true,
            copies: [0.0; 2],
            first: [0.0; 2],
        });
        self.live.push(m);
        self.metrics.floods_sampled += 1;
        self.metrics.floods_represented += weight;
        for i in 1..=12 {
            self.engine
                .at(now + i * 5 * SEC, Kind::AntiEntropy, m, 0, 0);
        }
        self.engine
            .at(now + CACHE_AGE + 5 * SEC, Kind::FloodEnd, m, 0, 0);
        if self.covered(origin, topic) {
            self.light_push(m, origin, 0);
        } else {
            self.forward(origin, m, now, origin);
            self.push_to_leaves(origin, m, now);
        }
    }

    fn seen(&self, m: u32, x: u32) -> bool {
        self.floods[m as usize].state[x as usize] & SEEN != 0
    }

    /// Bytes of one payload frame to `to`, and whether the outer signature is dropped.
    /// `None` when `from` holds only `SGSS` and `to` cannot read it.
    fn payload_frame(&mut self, m: u32, from: u32, to: u32) -> Option<(u64, bool)> {
        let f = &self.floods[m as usize];
        let full = TOPIC_FRAME[f.topic];
        if self.cfg.single_sig != SingleSig::Send || f.topic == GROUP {
            return Some((full, false));
        }
        if !self.nodes[to as usize].old {
            return Some((full - OUTER_SIG, true));
        }
        if f.state[from as usize] & SIGNED != 0 {
            return Some((full, false));
        }
        self.metrics.single_sig_unservable += 1;
        None
    }

    fn send_payload(&mut self, m: u32, from: u32, to: u32, t: u64, relayed: bool) {
        let Some((bytes, stripped)) = self.payload_frame(m, from, to) else {
            return;
        };
        let f = &self.floods[m as usize];
        let (class, w) = (class_of(f.topic), f.weight);
        if from == f.origin {
            self.accounts[from as usize].own_publish += bytes as f64 * w;
        }
        if let Some(at) = self.send(t, from, to, class, Purpose::Payload, bytes, w, relayed) {
            let tag = if stripped { from | STRIPPED } else { from };
            self.engine.at(at, Kind::Payload, m, to, tag);
        }
    }

    /// Charges and schedules a small control op; unnegotiated sessions need it signed.
    fn send_control(&mut self, m: u32, from: u32, to: u32, t: u64, relayed: bool, kind: Kind) {
        let f = &self.floods[m as usize];
        let (topic, w) = (f.topic, f.weight);
        let signed = self.nodes[from as usize].unnegotiated || self.nodes[to as usize].unnegotiated;
        if signed && kind == Kind::Prune {
            // `[C]` Wire PRUNE needs a negotiated session.
            return;
        }
        let bytes = CONTROL_OP + if signed { OUTER_SIG } else { 0 };
        if kind == Kind::IHave {
            self.metrics.ihave_bytes += bytes as f64 * w;
            if signed {
                self.metrics.ihave_signed_bytes += bytes as f64 * w;
            }
        }
        let class = class_of(topic);
        if let Some(at) = self.send(t, from, to, class, Purpose::Repair, bytes, w, relayed) {
            let a = if kind == Kind::Prune { topic as u32 } else { m };
            self.engine.at(at, kind, a, to, from);
        }
    }

    fn eager_limits(&self, x: u32) -> (usize, usize) {
        if self.nodes[x as usize].full {
            (FULL_EAGER_MIN, FULL_EAGER_MAX)
        } else {
            (LEAF_EAGER, LEAF_EAGER)
        }
    }

    fn eager_count(&self, x: u32, topic: usize) -> usize {
        self.mesh(x)
            .iter()
            .filter(|l| l.eager >> topic & 1 == 1 && !self.covered(l.peer, topic))
            .count()
    }

    /// Sets one end's eager bit for a neighbour, respecting the degree ceiling.
    pub fn set_eager(&mut self, x: u32, peer: u32, topic: usize, on: bool) {
        let bit = 1u16 << topic;
        if let Some(i) = self.mesh(x).iter().position(|l| l.peer == peer) {
            if on && self.mesh(x)[i].eager & bit == 0 {
                if self.eager_count(x, topic) >= self.eager_limits(x).1 {
                    return;
                }
                self.mesh_mut(x)[i].eager |= bit;
            } else if !on {
                self.mesh_mut(x)[i].eager &= !bit;
            }
        } else if self.policy.bounded {
            // Plane D links do not count toward the overlay degree.
            for l in &mut self.nodes[x as usize].leaves {
                if l.peer == peer {
                    if on {
                        l.eager |= bit;
                    } else {
                        l.eager &= !bit;
                    }
                }
            }
        }
    }

    /// `maintain_degree`, evaluated lazily at most every 30 s per topic.
    fn maintain(&mut self, x: u32, topic: usize, now: u64) {
        let tick = (now / SEC) as u32 + 1;
        let last = self.nodes[x as usize].maintained[topic];
        // A sampled topic carries 1/p of its real messages per flood. Stretching the
        // interval keeps the real number of messages between refills; otherwise every
        // sampled flood would meet a freshly refilled eager set and overstate copies.
        let every = MAINTAIN as f64 / self.sample_p[topic];
        if last != 0 && f64::from(tick.saturating_sub(last)) * (SEC as f64) < every {
            return;
        }
        self.nodes[x as usize].maintained[topic] = tick;
        let (min, max) = self.eager_limits(x);
        let mut count = self.eager_count(x, topic);
        let len = self.mesh(x).len();
        if len == 0 {
            return;
        }
        let start = self.rng.below(len);
        for i in 0..len {
            let j = (start + i) % len;
            let l = self.mesh(x)[j];
            if self.covered(l.peer, topic) {
                continue;
            }
            let bit = 1u16 << topic;
            if count < min && l.eager & bit == 0 {
                self.mesh_mut(x)[j].eager |= bit;
                count += 1;
            } else if count > max && l.eager & bit != 0 {
                self.mesh_mut(x)[j].eager &= !bit;
                count -= 1;
            }
        }
    }

    /// Eager push to the topic's eager set, `IHAVE` to a sample of the rest.
    fn forward(&mut self, x: u32, m: u32, t: u64, except: u32) {
        let topic = self.floods[m as usize].topic;
        self.maintain(x, topic, t);
        let mut eager = Vec::with_capacity(16);
        let mut lazy = Vec::with_capacity(48);
        let mut always = Vec::new();
        for l in self.mesh(x) {
            if l.peer == except || self.covered(l.peer, topic) {
                continue;
            }
            if l.eager >> topic & 1 == 1 {
                eager.push((l.peer, l.relayed));
            } else if self.nodes[l.peer as usize].unnegotiated
                || self.nodes[x as usize].unnegotiated
            {
                // `[C]` The D_lazy sample applies only to Wave 2 sessions.
                always.push((l.peer, l.relayed));
            } else {
                lazy.push((l.peer, l.relayed));
            }
        }
        if self.policy.bounded && self.nodes[x as usize].full {
            for l in &self.nodes[x as usize].leaves {
                if l.peer == except || self.covered(l.peer, topic) {
                    continue;
                }
                if l.eager >> topic & 1 == 1 {
                    eager.push((l.peer, false));
                } else {
                    always.push((l.peer, false));
                }
            }
        }
        let sends_idontwant = TOPIC_FRAME[topic] >= 1_024 && x != self.floods[m as usize].origin;
        for &(p, r) in &eager {
            self.send_payload(m, x, p, t, r);
            if sends_idontwant {
                // IDONTWANT: counted as bytes only; it suppressed 0.6% of live pushes.
                let w = self.floods[m as usize].weight;
                let class = class_of(topic);
                self.charge_pair(x, p, class, Purpose::Repair, CONTROL_OP as f64, w);
            }
        }
        for i in 0..lazy.len().min(D_LAZY) {
            let j = i + self.rng.below(lazy.len() - i);
            lazy.swap(i, j);
        }
        lazy.truncate(D_LAZY);
        let window = if is_revocation(topic) {
            COALESCE_CRITICAL
        } else {
            COALESCE_NORMAL
        };
        let flush = t + self.rng.below(window as usize) as u64;
        for (p, r) in lazy.into_iter().chain(always) {
            self.send_control(m, x, p, flush, r, Kind::IHave);
        }
    }

    /// A payload arrives at `x` through gossip or, with `push`, from a relay lease.
    pub fn on_payload(&mut self, m: u32, x: u32, tagged: u32, push: bool) {
        let from = tagged & !STRIPPED;
        let now = self.engine.now;
        if !self.floods[m as usize].open || !self.nodes[x as usize].up {
            return;
        }
        let full = usize::from(self.nodes[x as usize].full);
        let f = &mut self.floods[m as usize];
        let (topic, w) = (f.topic, f.weight);
        let first = f.state[x as usize] & SEEN == 0;
        f.copies[full] += 1.0;
        if tagged & STRIPPED == 0 {
            f.state[x as usize] |= SIGNED;
        }
        if !push {
            let c = if full == 1 {
                &mut self.metrics.gossip_copies_full
            } else {
                &mut self.metrics.gossip_copies_leaf
            };
            c[0] += w;
            c[1] += if first { w } else { 0.0 };
        } else if first {
            self.metrics.push_first += w;
        } else {
            self.metrics.push_deduped += w;
        }
        if !first {
            if !push {
                let relayed = self.link_relayed(x, from);
                self.set_eager(x, from, topic, false);
                self.send_control(m, x, from, now, relayed, Kind::Prune);
            }
            return;
        }
        let t = self.verify(x, now, w);
        let known = self.accept(m, x, t);
        if !push {
            self.set_eager(x, from, topic, true);
        }
        // P0 #2: a receiver that already holds the snapshot delivers it only.
        if self.fixed(x) && self.floods[m as usize].snapshot && known {
            return;
        }
        if !self.covered(x, topic) {
            self.forward(x, m, t, from);
        }
        self.push_to_leaves(x, m, t);
    }

    fn link_relayed(&self, x: u32, peer: u32) -> bool {
        self.mesh(x).iter().any(|l| l.peer == peer && l.relayed)
    }

    /// Marks first receipt and records latency. Returns whether every carried
    /// revocation was already known.
    fn accept(&mut self, m: u32, x: u32, t: u64) -> bool {
        let f = &mut self.floods[m as usize];
        let full = self.nodes[x as usize].full;
        let latency = t - f.t0;
        f.state[x as usize] = (f.state[x as usize] | SEEN) & !PENDING;
        if latency > 30 * SEC {
            f.state[x as usize] |= LATE;
        }
        f.first[usize::from(full)] += 1.0;
        let carries = f.carries;
        if self.nodes[x as usize].settled(f.t0) {
            match f.probe {
                Probe::App if f.t0 + 30 * SEC <= self.shock_at => {
                    if full {
                        self.metrics.app_latency_full.add(latency);
                    } else {
                        self.metrics.app_latency_leaf.add(latency);
                    }
                }
                Probe::Revocation if f.t0 + 30 * SEC <= self.shock_at => {
                    self.metrics.rev_online.add(latency);
                }
                _ => {}
            }
        }
        let known = carries & !self.nodes[x as usize].revoked == 0;
        self.learn_revocations(x, carries);
        known
    }

    pub fn learn_revocations(&mut self, x: u32, mask: u64) {
        let now = self.engine.now;
        let node = &mut self.nodes[x as usize];
        if !node.up {
            return;
        }
        node.revoked |= mask;
        if node.wake_missing != 0 && node.wake_missing & !node.revoked == 0 {
            let from = if node.wake_attach == 0 {
                now
            } else {
                node.wake_attach
            };
            node.wake_missing = 0;
            self.metrics.rev_waking.add(now - from);
        }
    }

    pub fn graft_delay(&self, x: u32, peer: u32, topic: usize, base: u64) -> u64 {
        if !self.fixed(x) {
            return base;
        }
        // P1 #7: clamp(1.5 * SRTT + flush, 80 ms, 1 s).
        let flush = if is_revocation(topic) {
            COALESCE_CRITICAL
        } else {
            COALESCE_NORMAL
        };
        (self.rtt(x, peer) * 3 / 2 + flush).clamp(GRAFT_PRIMARY, SEC)
    }

    pub fn on_ihave(&mut self, m: u32, x: u32, from: u32) {
        let f = &self.floods[m as usize];
        if !f.open || !self.nodes[x as usize].up || f.state[x as usize] & SEEN != 0 {
            return;
        }
        let (topic, w) = (f.topic, f.weight);
        if self.nodes[from as usize].unnegotiated || self.nodes[x as usize].unnegotiated {
            self.verify(x, self.engine.now, w);
        }
        let f = &mut self.floods[m as usize];
        if f.state[x as usize] & PENDING == 0 {
            f.state[x as usize] |= PENDING;
            f.head[x as usize] = NIL;
            self.metrics.graft_armed += w;
            let t = self.engine.now + self.graft_delay(x, from, topic, GRAFT_PRIMARY);
            self.engine.at(t, Kind::GraftTimer, m, x, from);
            return;
        }
        let mut len = 0;
        let mut at = f.head[x as usize];
        while at != NIL {
            len += 1;
            if f.fallback[at as usize].0 == from {
                return;
            }
            at = f.fallback[at as usize].1;
        }
        if len < MAX_FALLBACK_PEERS {
            f.fallback.push((from, f.head[x as usize]));
            f.head[x as usize] = f.fallback.len() as u32 - 1;
        }
    }

    pub fn on_graft_timer(&mut self, m: u32, x: u32, tagged: u32) {
        let peer = tagged & !FALLBACK;
        let f = &mut self.floods[m as usize];
        if !f.open || f.state[x as usize] & SEEN != 0 || !self.nodes[x as usize].up {
            return;
        }
        let (topic, w) = (f.topic, f.weight);
        let next = f.head[x as usize];
        let next = (next != NIL).then(|| f.fallback[next as usize]);
        match next {
            Some((_, rest)) => f.head[x as usize] = rest,
            None => f.state[x as usize] &= !PENDING,
        }
        if tagged & FALLBACK == 0 {
            self.metrics.graft_primary += w;
        } else {
            self.metrics.graft_fallback += w;
        }
        if let Some((q, _)) = next {
            let t = self.engine.now + self.graft_delay(x, q, topic, GRAFT_FALLBACK);
            self.engine.at(t, Kind::GraftTimer, m, x, q | FALLBACK);
        }
        self.set_eager(x, peer, topic, true);
        let relayed = self.link_relayed(x, peer);
        self.send_control(m, x, peer, self.engine.now, relayed, Kind::Graft);
    }

    pub fn on_graft(&mut self, m: u32, x: u32, from: u32) {
        let f = &self.floods[m as usize];
        if !f.open || !self.nodes[x as usize].up || f.state[x as usize] & SEEN == 0 {
            return;
        }
        let topic = f.topic;
        self.set_eager(x, from, topic, true);
        let relayed = self.link_relayed(x, from);
        self.send_payload(m, x, from, self.engine.now, relayed);
    }

    /// One 5 s slice of the 30 s anti-entropy round, for the nodes that still miss `m`.
    /// A suppressed Leaf uses the same slice for its lease high-water-mark check.
    pub fn on_anti_entropy(&mut self, m: u32) {
        let now = self.engine.now;
        let topic = self.floods[m as usize].topic;
        for x in 0..self.cfg.n as u32 {
            let node = &self.nodes[x as usize];
            if self.floods[m as usize].state[x as usize] & SEEN != 0
                || !node.up
                || node.stall_until > now
            {
                continue;
            }
            if !self.rng.chance(1.0 / 6.0) {
                continue;
            }
            let covered = self.covered(x, topic);
            let set = if covered {
                self.nodes[x as usize].relays.clone()
            } else {
                self.mesh(x).clone()
            };
            if set.is_empty() {
                continue;
            }
            let l = set[self.rng.below(set.len())];
            if !self.nodes[l.peer as usize].up || !self.seen(m, l.peer) {
                continue;
            }
            if covered {
                self.pull(m, x, l.peer);
            } else {
                self.send_payload(m, l.peer, x, now + self.rtt(x, l.peer), l.relayed);
            }
        }
    }

    // ---- leaf delivery ----

    /// Relay side of `X0XFLT`: today both leases get the payload; from Step 1 the
    /// Primary pushes and the Backup sends a digest, except for Critical topics.
    fn push_to_leaves(&mut self, x: u32, m: u32, t: u64) {
        let f = &self.floods[m as usize];
        let (topic, w, origin) = (f.topic, f.weight, f.origin);
        if !self.pushed(topic) || self.nodes[x as usize].leaves.is_empty() {
            return;
        }
        let v2 = self.policy.suppress_app;
        let critical = is_revocation(topic);
        for i in 0..self.nodes[x as usize].leaves.len() {
            let l = self.nodes[x as usize].leaves[i];
            let old = self.nodes[l.peer as usize].old;
            // A v1 lease covers application topics only.
            if l.peer == origin || l.role == STANDBY || (old && is_discovery(topic)) {
                continue;
            }
            // A Leaf on today's release keeps v1: payload from both relays.
            let digest = v2 && !old && l.role == BACKUP && !critical;
            if digest {
                let class = class_of(topic);
                if let Some(at) =
                    self.send(t, x, l.peer, class, Purpose::Push, PUSH_DIGEST, w, false)
                {
                    self.engine.at(at, Kind::LeafDigest, m, l.peer, x);
                }
            } else {
                self.push_payload(m, x, l.peer, t);
            }
        }
    }

    fn push_payload(&mut self, m: u32, relay: u32, leaf: u32, t: u64) {
        let f = &self.floods[m as usize];
        let (topic, w) = (f.topic, f.weight);
        // Topics without a registered inner-signature validator keep the outer one.
        let old = self.nodes[leaf as usize].old;
        let strip = self.policy.suppress_app && !old && topic != GROUP;
        let bytes = TOPIC_FRAME[topic] - if strip { OUTER_SIG } else { 0 };
        let class = class_of(topic);
        if let Some(at) = self.send(t, relay, leaf, class, Purpose::Push, bytes, w, false) {
            let tag = if strip { relay | STRIPPED } else { relay };
            self.engine.at(at, Kind::LeafPush, m, leaf, tag);
        }
    }

    pub fn on_digest(&mut self, m: u32, leaf: u32, relay: u32) {
        if self.floods[m as usize].open && !self.seen(m, leaf) {
            let wait = (2 * self.rtt(leaf, relay)).clamp(100 * MS, 350 * MS);
            self.engine
                .at(self.engine.now + wait, Kind::PullTimer, m, leaf, relay);
        }
    }

    pub fn on_pull_timer(&mut self, m: u32, leaf: u32, relay: u32) {
        if self.floods[m as usize].open && !self.seen(m, leaf) && self.nodes[leaf as usize].up {
            self.metrics.digest_pulls += 1;
            self.pull(m, leaf, relay);
        }
    }

    fn pull(&mut self, m: u32, leaf: u32, relay: u32) {
        let f = &self.floods[m as usize];
        let (class, w) = (class_of(f.topic), f.weight);
        let now = self.engine.now;
        if let Some(at) = self.send(now, leaf, relay, class, Purpose::Push, SMALL_RPC, w, false) {
            self.engine.at(at, Kind::Pull, m, relay, leaf);
        }
    }

    pub fn on_pull(&mut self, m: u32, relay: u32, leaf: u32) {
        if self.floods[m as usize].open && self.seen(m, relay) && self.nodes[relay as usize].up {
            self.push_payload(m, relay, leaf, self.engine.now);
        }
    }

    /// `X0XLTP` publish from a suppressed Leaf, with a 2 s ack timeout per attempt.
    pub fn light_push(&mut self, m: u32, leaf: u32, attempt: usize) {
        if !self.floods[m as usize].open || !self.nodes[leaf as usize].up || attempt > 12 {
            return;
        }
        let f = &self.floods[m as usize];
        let (topic, w) = (f.topic, f.weight);
        let now = self.engine.now;
        let relays = &self.nodes[leaf as usize].relays;
        if !relays.is_empty() {
            let relay = relays[attempt % relays.len()].peer;
            let class = class_of(topic);
            let bytes = TOPIC_FRAME[topic];
            if let Some(at) = self.send(now, leaf, relay, class, Purpose::Push, bytes, w, false) {
                self.engine.at(at, Kind::LightPush, m, relay, leaf);
                return;
            }
        }
        self.engine.at(
            now + 2 * SEC,
            Kind::LightPushRetry,
            m,
            leaf,
            attempt as u32 + 1,
        );
    }

    pub fn on_light_push(&mut self, m: u32, relay: u32, leaf: u32) {
        if !self.floods[m as usize].open || self.seen(m, relay) {
            return;
        }
        if !self.nodes[relay as usize].up {
            let next = self.engine.now + 2 * SEC;
            let relays = &self.nodes[leaf as usize].relays;
            let failed = relays.iter().position(|l| l.peer == relay);
            let attempt = failed.map_or(0, |i| i as u32 + 1);
            self.engine.at(next, Kind::LightPushRetry, m, leaf, attempt);
            return;
        }
        let w = self.floods[m as usize].weight;
        let t = self.verify(relay, self.engine.now, w);
        let f = &mut self.floods[m as usize];
        f.state[relay as usize] |= SIGNED;
        f.copies[1] += 1.0;
        self.accept(m, relay, t);
        self.forward(relay, m, t, leaf);
        self.push_to_leaves(relay, m, t);
    }

    /// A new lease reports its high-water mark; the Leaf pulls what it missed from
    /// the relay's 60 s ring buffer.
    pub fn catch_up(&mut self, leaf: u32, relay: u32) {
        for i in 0..self.live.len() {
            let m = self.live[i];
            let topic = self.floods[m as usize].topic;
            if self.covered(leaf, topic) && !self.seen(m, leaf) && self.seen(m, relay) {
                self.pull(m, leaf, relay);
            }
        }
    }

    pub fn on_flood_end(&mut self, m: u32) {
        self.live.retain(|&x| x != m);
        let shock_at = self.shock_at;
        let f = &mut self.floods[m as usize];
        f.open = false;
        let state = std::mem::take(&mut f.state);
        let head = std::mem::take(&mut f.head);
        f.fallback = Vec::new();
        let (t0, probe, origin) = (f.t0, f.probe, f.origin);
        let crossed = t0 + 30 * SEC > shock_at;
        if probe != Probe::Background {
            for (x, node) in self.nodes.iter().enumerate() {
                if !node.up || !node.settled(t0) || x == origin as usize {
                    continue;
                }
                let ok = state[x] & (SEEN | LATE) == SEEN;
                match (probe, crossed) {
                    (_, true) => self.metrics.shock_delivery.add(ok),
                    (Probe::App, _) => self.metrics.app_delivery.add(ok),
                    _ => self.metrics.rev_delivery.add(ok),
                }
            }
        }
        if !crossed {
            let f = &self.floods[m as usize];
            let add = |to: &mut [f64; 2], i: usize| {
                to[0] += f.copies[i];
                to[1] += f.first[i];
            };
            match probe {
                Probe::App => {
                    add(&mut self.metrics.app_copies_leaf, 0);
                    add(&mut self.metrics.app_copies_full, 1);
                }
                Probe::Revocation => add(&mut self.metrics.critical_copies_leaf, 0),
                Probe::Background => {}
            }
        }
        self.pool.push((state, head));
    }
}
