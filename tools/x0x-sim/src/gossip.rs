//! PlumTree floods and leaf delivery (relay push, digest, pull, LightPush).

use crate::config::{is_discovery, is_revocation, SingleSig};
use crate::engine::Kind;
use crate::frames::*;
use crate::metrics::{Class, Frame, Purpose, PLAN_CLASSES};
use crate::rng::{mix, Rng};
use crate::sim::{class_of, stream, Phase, Sim, BACKUP, BUDGET, STANDBY};
use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};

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

/// Fixed hash, so that a run does not depend on the process.
#[derive(Default)]
pub struct IdHasher(u64);

impl Hasher for IdHasher {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = mix(self.0 ^ u64::from(b));
        }
    }
    fn write_u32(&mut self, x: u32) {
        self.0 = mix(u64::from(x));
    }
}

/// Per-node flags and the head of the node's fallback advertiser list.
enum Cells {
    Dense(Vec<u8>, Vec<u32>),
    /// For snapshots that stop at informed receivers and so reach few nodes.
    Sparse(HashMap<u32, (u8, u32), BuildHasherDefault<IdHasher>>),
}

impl Cells {
    fn flags(&self, x: u32) -> u8 {
        match self {
            Self::Dense(state, _) => state[x as usize],
            Self::Sparse(map) => map.get(&x).map_or(0, |c| c.0),
        }
    }

    fn head(&self, x: u32) -> u32 {
        match self {
            Self::Dense(_, head) => head[x as usize],
            Self::Sparse(map) => map.get(&x).map_or(NIL, |c| c.1),
        }
    }

    fn cell(&mut self, x: u32) -> (&mut u8, &mut u32) {
        match self {
            Self::Dense(state, head) => (&mut state[x as usize], &mut head[x as usize]),
            Self::Sparse(map) => {
                let c = map.entry(x).or_insert((0, NIL));
                (&mut c.0, &mut c.1)
            }
        }
    }

    fn set(&mut self, x: u32, flags: u8) {
        *self.cell(x).0 |= flags;
    }

    fn clear(&mut self, x: u32, flags: u8) {
        *self.cell(x).0 &= !flags;
    }
}

/// Anti-entropy rounds of one topic in one 5 s slice, grouped by the peer that is asked.
#[derive(Clone, Default)]
pub struct Rounds {
    /// The slice plus one.
    slice: u64,
    /// `asks[start[p]..start[p + 1]]` are the nodes that ask `p`.
    start: Vec<u32>,
    asks: Vec<u32>,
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
    /// A revocation that the simulator issued, or one of its extra carriers.
    pub injected: bool,
    cells: Cells,
    fallback: Vec<(u32, u32)>,
    /// Nodes that hold the message, for sparse floods.
    holders: Vec<u32>,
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
        let sparse = snapshot && self.policy.fixed;
        let mut cells = if sparse {
            Cells::Sparse(HashMap::default())
        } else {
            let (mut state, mut head) = self.pool.pop().unwrap_or_default();
            state.clear();
            state.resize(n, 0);
            head.clear();
            head.resize(n, NIL);
            Cells::Dense(state, head)
        };
        cells.set(origin, SEEN | SIGNED);
        let m = self.floods.len() as u32;
        self.floods.push(Flood {
            topic,
            weight,
            origin,
            t0: now,
            probe,
            carries,
            snapshot,
            injected: is_revocation(topic) && !snapshot,
            cells,
            fallback: Vec::new(),
            holders: Vec::new(),
            open: true,
            copies: [0.0; 2],
            first: [0.0; 2],
        });
        if !sparse {
            self.live.push(m);
        }
        self.keep(m, origin);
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
            // `[C]` An own publish waits up to 250 ms for upload tokens.
            let bytes = (self.cfg.topic_frame[topic] * self.eager_limit(origin) as u64) as f64;
            let t = now + self.nodes[origin as usize].cap.pace(now, bytes);
            self.forward(origin, m, t, origin);
            self.push_to_leaves(origin, m, t);
        }
    }

    /// Puts the message in the 60 s cache of `x`.
    fn keep(&mut self, m: u32, x: u32) {
        let f = &mut self.floods[m as usize];
        let node = &mut self.nodes[x as usize];
        node.cached[f.topic] = (self.engine.now / SEC) as u32 + 1;
        if let Cells::Sparse(_) = f.cells {
            f.holders.push(x);
            if node.full && self.policy.suppress_discovery {
                node.recent.push(m);
            }
        }
    }

    fn draws(&mut self, topic: usize) -> &mut Rng {
        stream(&mut self.rng, &mut self.rev_rng, class_of(topic))
    }

    /// Counts gossip bytes by topic and frame kind, as the node's own meters do.
    fn count_frame(&mut self, x: u32, topic: usize, kind: Frame, bytes: f64) {
        let acc = &mut self.accounts[x as usize];
        acc.frames[topic][kind as usize] += bytes;
    }

    fn seen(&self, m: u32, x: u32) -> bool {
        self.floods[m as usize].cells.flags(x) & SEEN != 0
    }

    /// Bytes of one payload frame to `to`, and whether the outer signature is dropped.
    /// `None` when `from` holds only `SGSS` and `to` cannot read it.
    fn payload_frame(&mut self, m: u32, from: u32, to: u32) -> Option<(u64, bool)> {
        let f = &self.floods[m as usize];
        let full = self.cfg.topic_frame[f.topic];
        if self.cfg.single_sig != SingleSig::Send || f.topic == GROUP {
            return Some((full, false));
        }
        // Only a node that negotiated `CAP_SINGLE_SIG_V1` can send or read `SGSS`.
        if !self.nodes[from as usize].old && !self.nodes[to as usize].old {
            return Some((full - OUTER_SIG, true));
        }
        if f.cells.flags(from) & SIGNED != 0 {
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
        let (topic, class, w) = (f.topic, class_of(f.topic), f.weight);
        if from == f.origin {
            self.accounts[from as usize].own_publish += bytes as f64 * w;
        }
        self.count_frame(from, topic, Frame::Eager, bytes as f64 * w);
        self.accounts[from as usize].eager_frames[topic] += w;
        if let Some(at) = self.send(
            t,
            from,
            to,
            class,
            Purpose::Payload,
            bytes,
            w,
            relayed,
            Some(m),
        ) {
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
        let frame = match kind {
            Kind::IHave => Frame::IHave,
            Kind::Prune => Frame::Prune,
            _ => Frame::Graft,
        };
        self.count_frame(from, topic, frame, bytes as f64 * w);
        let class = class_of(topic);
        if let Some(at) = self.send(
            t,
            from,
            to,
            class,
            Purpose::Repair,
            bytes,
            w,
            relayed,
            Some(m),
        ) {
            let a = if kind == Kind::Prune { topic as u32 } else { m };
            self.engine.at(at, kind, a, to, from);
        }
    }

    /// Refill target and ceiling of the eager set; x0x sets one value for both.
    pub fn eager_limit(&self, x: u32) -> usize {
        if self.nodes[x as usize].full {
            FULL_EAGER
        } else {
            LEAF_EAGER
        }
    }

    /// The overlay link from `x` to `peer`, if it is one.
    fn link(&self, x: u32, peer: u32) -> Option<usize> {
        self.mesh(x).iter().position(|l| l.peer == peer)
    }

    /// Whether `x` has a lazy peer in the topic other than `except`.
    fn has_lazy(&self, x: u32, topic: usize, except: u32) -> bool {
        self.mesh(x)
            .iter()
            .any(|l| l.peer != except && !l.is_eager(topic) && !self.covered(l.peer, topic))
    }

    fn now_ms(&self) -> u32 {
        (self.engine.now / MS) as u32
    }

    fn demote(&mut self, x: u32, link: usize, topic: usize) {
        let until = self.now_ms() + (PRUNE_BACKOFF / MS) as u32;
        let l = &mut self.mesh_mut(x)[link];
        l.eager &= !(1 << topic);
        l.backoff[topic] = until;
    }

    /// `[C]` `prune_peer_for_duplicate_at`: a duplicate demotes its sender, except the last
    /// eager peer while the topic has lazy ones. A lazy sender also gets a wire PRUNE.
    fn prune_duplicate(&mut self, m: u32, x: u32, peer: u32, topic: usize) {
        let Some(i) = self.link(x, peer) else { return };
        let link = self.mesh(x)[i];
        let eager = link.is_eager(topic);
        if eager {
            if self.eager_count(x, topic) <= 1 && self.has_lazy(x, topic, peer) {
                return;
            }
            self.demote(x, i, topic);
        }
        let now = self.now_ms();
        if link.pruned_at == 0 || now + 1 >= link.pruned_at + (WIRE_PRUNE_EVERY / MS) as u32 {
            self.mesh_mut(x)[i].pruned_at = now + 1;
            self.send_control(m, x, peer, self.engine.now, link.relayed, Kind::Prune);
        }
    }

    /// `[C]` `apply_wire_prune_at`: `peer` asks `x` to stop pushing. The last eager peer
    /// goes only when another one can take its place.
    pub fn on_wire_prune(&mut self, x: u32, peer: u32, topic: usize) {
        if !self.nodes[x as usize].up {
            return;
        }
        let Some(i) = self.link(x, peer) else {
            // Plane D links are outside the overlay's eager set.
            self.set_leaf_eager(x, peer, topic, false);
            return;
        };
        if !self.mesh(x)[i].is_eager(topic) {
            return;
        }
        if self.eager_count(x, topic) <= 1 && self.has_lazy(x, topic, peer) {
            let now = self.now_ms();
            let next = self.mesh(x).iter().position(|l| {
                l.peer != peer && l.backoff[topic] <= now && !self.covered(l.peer, topic)
            });
            let Some(next) = next else { return };
            self.mesh_mut(x)[next].eager |= 1 << topic;
        }
        self.demote(x, i, topic);
    }

    fn eager_count(&self, x: u32, topic: usize) -> usize {
        self.mesh(x)
            .iter()
            .filter(|l| l.is_eager(topic) && !self.covered(l.peer, topic))
            .count()
    }

    fn set_leaf_eager(&mut self, x: u32, leaf: u32, topic: usize, on: bool) {
        if !self.policy.bounded {
            return;
        }
        for l in &mut self.nodes[x as usize].leaves {
            if l.peer == leaf {
                l.eager = l.eager & !(1 << topic) | u16::from(on) << topic;
            }
        }
    }

    /// Promotes `peer` after a GRAFT, within the degree ceiling and outside its backoff.
    fn graft(&mut self, x: u32, peer: u32, topic: usize) {
        let Some(i) = self.link(x, peer) else {
            self.set_leaf_eager(x, peer, topic, true);
            return;
        };
        let l = self.mesh(x)[i];
        if !l.is_eager(topic)
            && l.backoff[topic] <= self.now_ms()
            && self.eager_count(x, topic) < self.eager_limit(x)
        {
            self.mesh_mut(x)[i].eager |= 1 << topic;
        }
    }

    /// Whether a 30 s `maintain_degree` tick of `x` fell between two times in seconds.
    fn ticked(&self, x: u32, from: u32, to: u32) -> bool {
        let every = (MAINTAIN / SEC) as u32;
        let phase = (mix(u64::from(x) ^ 0x3a) % u64::from(every)) as u32;
        (from + phase) / every < (to + phase) / every
    }

    /// `maintain_degree`, evaluated lazily when the topic carries a message.
    fn maintain(&mut self, x: u32, topic: usize) {
        let now = (self.engine.now / SEC) as u32 + 1;
        let node = &self.nodes[x as usize];
        let (last, changed) = (node.maintained[topic], node.links_changed);
        let p = self.sample_p[topic];
        // A sampled topic carries 1/p of its real messages per flood. Stretching the
        // interval keeps the real number of messages between refills; otherwise every
        // sampled flood would meet a freshly refilled eager set and overstate copies.
        let due = last == 0
            || changed > last && self.ticked(x, changed, now)
            || if p < 1.0 {
                f64::from(now - last) * SEC as f64 >= MAINTAIN as f64 / p
            } else {
                self.ticked(x, last, now)
            };
        let len = self.mesh(x).len();
        if !due || len == 0 {
            return;
        }
        self.nodes[x as usize].maintained[topic] = now;
        let limit = self.eager_limit(x);
        let mut count = self.eager_count(x, topic);
        let start = self.draws(topic).below(len);
        let now_ms = self.now_ms();
        let bit = 1u16 << topic;
        let mut cooling = None;
        for i in 0..len {
            let j = (start + i) % len;
            let l = self.mesh(x)[j];
            if self.covered(l.peer, topic) {
                continue;
            }
            if l.eager & bit == 0 {
                if l.backoff[topic] > now_ms {
                    cooling = cooling.or(Some(j));
                } else if count < limit {
                    self.mesh_mut(x)[j].eager |= bit;
                    count += 1;
                }
            } else if count > limit {
                self.mesh_mut(x)[j].eager &= !bit;
                count -= 1;
            }
        }
        // `[C]` An empty eager set takes a peer back before its backoff ends.
        if let (0, Some(j)) = (count, cooling) {
            self.mesh_mut(x)[j].eager |= bit;
        }
    }

    /// Eager push to the topic's eager set, `IHAVE` to a sample of the rest.
    fn forward(&mut self, x: u32, m: u32, t: u64, except: u32) {
        let topic = self.floods[m as usize].topic;
        self.maintain(x, topic);
        let mut eager = Vec::with_capacity(16);
        let mut lazy = Vec::with_capacity(48);
        let mut always = Vec::new();
        for l in self.mesh(x) {
            if l.peer == except || self.covered(l.peer, topic) {
                continue;
            }
            if l.is_eager(topic) {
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
                // A v1 lease of a Leaf on today's release is not a PlumTree link.
                if l.peer == except || !self.uses_relays(l.peer) || self.covered(l.peer, topic) {
                    continue;
                }
                if l.is_eager(topic) {
                    eager.push((l.peer, false));
                } else {
                    always.push((l.peer, false));
                }
            }
        }
        let (origin, w) = {
            let f = &self.floods[m as usize];
            (f.origin, f.weight)
        };
        let forwarded = x != origin;
        // `[C]` `LazyForward`: a Leaf low on upload tokens announces to its eager peers.
        // Revocation topics never degrade.
        let now = self.engine.now;
        let degraded =
            forwarded && !is_revocation(topic) && self.nodes[x as usize].cap.degraded(now);
        if degraded {
            self.metrics.degraded += w;
        }
        let sends_idontwant = forwarded && self.cfg.topic_frame[topic] >= 1_024;
        for &(p, r) in &eager {
            if degraded {
                always.push((p, r));
            } else {
                self.send_payload(m, x, p, t, r);
            }
            if sends_idontwant {
                // IDONTWANT: counted as bytes only; it suppressed 0.6% of live pushes.
                let bytes = CONTROL_OP as f64;
                self.count_frame(x, topic, Frame::IDontWant, bytes * w);
                self.charge_pair(x, p, class_of(topic), Purpose::Repair, bytes, w);
            }
        }
        for i in 0..lazy.len().min(D_LAZY) {
            let j = i + self.draws(topic).below(lazy.len() - i);
            lazy.swap(i, j);
        }
        lazy.truncate(D_LAZY);
        let window = self.flush_window(topic);
        let flush = t + self.draws(topic).below(window as usize) as u64;
        for (p, r) in lazy.into_iter().chain(always) {
            self.send_control(m, x, p, flush, r, Kind::IHave);
        }
    }

    /// A payload arrives at `x` through gossip or, with `push`, from a relay lease.
    pub fn on_payload(&mut self, m: u32, x: u32, tagged: u32, push: bool) {
        let from = tagged & !STRIPPED;
        if !self.floods[m as usize].open || !self.nodes[x as usize].up {
            return;
        }
        let full = usize::from(self.nodes[x as usize].full);
        let f = &mut self.floods[m as usize];
        let (topic, w) = (f.topic, f.weight);
        let first = f.cells.flags(x) & SEEN == 0;
        f.copies[full] += 1.0;
        if tagged & STRIPPED == 0 {
            f.cells.set(x, SIGNED);
        }
        if !push {
            let c = if full == 1 {
                &mut self.metrics.gossip_copies_full
            } else {
                &mut self.metrics.gossip_copies_leaf
            };
            c[0] += w;
            c[1] += if first { w } else { 0.0 };
            self.key_cache_reply(x, from, topic, w);
        } else if first {
            self.metrics.push_first += w;
        } else {
            self.metrics.push_deduped += w;
        }
        if !first {
            if !push {
                self.prune_duplicate(m, x, from, topic);
            }
            return;
        }
        let t = self.verify(x, m);
        let known = self.accept(m, x, t);
        // P0 #2: a receiver that already holds the snapshot delivers it only.
        if self.fixed(x) && self.floods[m as usize].snapshot && known {
            return;
        }
        if !self.covered(x, topic) {
            self.forward(x, m, t, from);
        }
        self.push_to_leaves(x, m, t);
    }

    /// `KEY_CACHE_CONTROL` frames that answer gossip payloads. SIM-PLAN gates only control
    /// topics, so replies on other topics belong to the class of that topic.
    fn key_cache_reply(&mut self, x: u32, to: u32, topic: usize, w: f64) {
        let class = match class_of(topic) {
            c if (c as usize) < PLAN_CLASSES => Class::KeyCache,
            c => c,
        };
        let (bytes, w) = (KEY_CACHE_CONTROL as f64, w * KEY_CACHE_PER_PAYLOAD);
        self.count_frame(x, topic, Frame::KeyCache, bytes * w);
        self.charge_pair(x, to, class, Purpose::Repair, bytes, w);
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
        f.cells.clear(x, PENDING);
        f.cells
            .set(x, if latency > BUDGET { SEEN | LATE } else { SEEN });
        f.first[usize::from(full)] += 1.0;
        let (carries, t0, probe) = (f.carries, f.t0, f.probe);
        self.keep(m, x);
        if self.nodes[x as usize].settled(t0) {
            let healing = self.phase(t0) == Phase::Healing;
            match probe {
                Probe::App if healing => self.metrics.app_latency_healing.add(latency),
                _ if healing => {}
                Probe::App => {
                    if full {
                        self.metrics.app_latency_full.add(latency);
                    } else {
                        self.metrics.app_latency_leaf.add(latency);
                    }
                }
                Probe::Revocation => self.metrics.rev_online.add(latency),
                Probe::Background => {}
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
            let from = node.wake_start();
            node.wake_missing = 0;
            self.metrics.rev_waking.add(now - from);
        }
    }

    /// Longest wait of an `IHAVE` for its flush.
    fn flush_window(&self, topic: usize) -> u64 {
        if is_revocation(topic) {
            COALESCE_CRITICAL
        } else {
            self.cfg.ihave_flush
        }
    }

    pub fn graft_delay(&self, x: u32, peer: u32, topic: usize, base: u64) -> u64 {
        if !self.fixed(x) {
            return base;
        }
        // P1 #7: clamp(1.5 * SRTT + flush, 80 ms, 1 s).
        let flush = self.flush_window(topic);
        (self.rtt(x, peer) * 3 / 2 + flush).clamp(GRAFT_PRIMARY, SEC)
    }

    pub fn on_ihave(&mut self, m: u32, x: u32, from: u32) {
        let f = &self.floods[m as usize];
        if !f.open || !self.nodes[x as usize].up || f.cells.flags(x) & SEEN != 0 {
            return;
        }
        let (topic, w) = (f.topic, f.weight);
        if self.nodes[from as usize].unnegotiated || self.nodes[x as usize].unnegotiated {
            self.verify(x, m);
        }
        let f = &mut self.floods[m as usize];
        if f.cells.flags(x) & PENDING == 0 {
            f.cells.set(x, PENDING);
            if !self.nodes[x as usize].full {
                self.metrics.graft_armed += w;
            }
            let t = self.engine.now + self.graft_delay(x, from, topic, GRAFT_PRIMARY);
            self.engine.at(t, Kind::GraftTimer, m, x, from);
            return;
        }
        let mut len = 0;
        let mut at = f.cells.head(x);
        while at != NIL {
            len += 1;
            if f.fallback[at as usize].0 == from {
                return;
            }
            at = f.fallback[at as usize].1;
        }
        if len < MAX_FALLBACK_PEERS {
            f.fallback.push((from, f.cells.head(x)));
            *f.cells.cell(x).1 = f.fallback.len() as u32 - 1;
        }
    }

    pub fn on_graft_timer(&mut self, m: u32, x: u32, tagged: u32) {
        let peer = tagged & !FALLBACK;
        let f = &mut self.floods[m as usize];
        if !f.open || f.cells.flags(x) & SEEN != 0 || !self.nodes[x as usize].up {
            return;
        }
        let (topic, w) = (f.topic, f.weight);
        let next = f.cells.head(x);
        let next = (next != NIL).then(|| f.fallback[next as usize]);
        match next {
            Some((_, rest)) => *f.cells.cell(x).1 = rest,
            None => f.cells.clear(x, PENDING),
        }
        // The live counts to compare with come from Leaves.
        if !self.nodes[x as usize].full {
            let m = &mut self.metrics;
            *if tagged & FALLBACK == 0 {
                &mut m.graft_primary
            } else {
                &mut m.graft_fallback
            } += w;
        }
        if let Some((q, _)) = next {
            let t = self.engine.now + self.graft_delay(x, q, topic, GRAFT_FALLBACK);
            self.engine.at(t, Kind::GraftTimer, m, x, q | FALLBACK);
        }
        self.graft(x, peer, topic);
        let relayed = self.link_relayed(x, peer);
        self.send_control(m, x, peer, self.engine.now, relayed, Kind::Graft);
    }

    pub fn on_graft(&mut self, m: u32, x: u32, from: u32) {
        let f = &self.floods[m as usize];
        if !f.open || !self.nodes[x as usize].up || f.cells.flags(x) & SEEN == 0 {
            return;
        }
        let topic = f.topic;
        self.graft(x, from, topic);
        let relayed = self.link_relayed(x, from);
        self.send_payload(m, x, from, self.engine.now, relayed);
    }

    /// Fills the table of the current 5 s slice: which nodes start their 30 s round now,
    /// and whom they ask. All cached messages of a topic share the round and the peer, as
    /// in the gossip crate. A suppressed Leaf learns the high-water mark from its 150 s
    /// lease renewals instead.
    fn plan_rounds(&mut self, topic: usize) {
        let slice = self.engine.now / (5 * SEC);
        if self.rounds[topic].slice == slice + 1 {
            return;
        }
        let n = self.cfg.n;
        let mut rounds = std::mem::take(&mut self.rounds[topic]);
        rounds.slice = slice + 1;
        rounds.start.clear();
        rounds.start.resize(n + 1, 0);
        let mut pairs: Vec<(u32, u32)> = Vec::with_capacity(n / 4);
        for x in 0..n as u32 {
            let phase = mix(u64::from(x) ^ 0xae);
            let covered = self.covered(x, topic);
            let every = if covered { LEASE_RENEW_S } else { 30.0 };
            if !slice
                .wrapping_add(phase >> 1)
                .is_multiple_of((every / 5.0) as u64)
            {
                continue;
            }
            let set = if covered {
                &self.nodes[x as usize].relays
            } else {
                self.mesh(x)
            };
            if set.is_empty() {
                continue;
            }
            let pick = mix(slice << 20 ^ (topic as u64) << 40 ^ phase) >> 1;
            let peer = set[pick as usize % set.len()].peer;
            pairs.push((peer, x));
            rounds.start[peer as usize + 1] += 1;
        }
        for p in 0..n {
            rounds.start[p + 1] += rounds.start[p];
        }
        let mut next = rounds.start.clone();
        rounds.asks.clear();
        rounds.asks.resize(pairs.len(), 0);
        for (peer, x) in pairs {
            rounds.asks[next[peer as usize] as usize] = x;
            next[peer as usize] += 1;
        }
        self.rounds[topic] = rounds;
    }

    /// One 5 s slice of anti-entropy, for the nodes that still miss `m`.
    pub fn on_anti_entropy(&mut self, m: u32) {
        let topic = self.floods[m as usize].topic;
        self.plan_rounds(topic);
        let rounds = std::mem::take(&mut self.rounds[topic]);
        let asks = |p: u32| {
            let (a, b) = (rounds.start[p as usize], rounds.start[p as usize + 1]);
            &rounds.asks[a as usize..b as usize]
        };
        if let Cells::Sparse(_) = self.floods[m as usize].cells {
            for i in 0..self.floods[m as usize].holders.len() {
                let peer = self.floods[m as usize].holders[i];
                for &x in asks(peer) {
                    self.repair(m, topic, x, peer);
                }
            }
        } else {
            for peer in 0..self.cfg.n as u32 {
                for &x in asks(peer) {
                    self.repair(m, topic, x, peer);
                }
            }
        }
        self.rounds[topic] = rounds;
    }

    fn repair(&mut self, m: u32, topic: usize, x: u32, peer: u32) {
        let now = self.engine.now;
        let node = &self.nodes[x as usize];
        if !node.up
            || node.stall_until > now
            || !self.nodes[peer as usize].up
            || self.seen(m, x)
            || !self.seen(m, peer)
        {
            return;
        }
        if !self.covered(x, topic) {
            let Some(i) = self.link(x, peer) else { return };
            let relayed = self.mesh(x)[i].relayed;
            self.send_payload(m, peer, x, now + self.rtt(x, peer), relayed);
        } else if node.relays.iter().any(|l| l.peer == peer) {
            self.pull(m, x, peer);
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
                if let Some(at) = self.send(
                    t,
                    x,
                    l.peer,
                    class,
                    Purpose::Push,
                    PUSH_DIGEST,
                    w,
                    false,
                    Some(m),
                ) {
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
        let bytes = self.cfg.topic_frame[topic] - if strip { OUTER_SIG } else { 0 };
        let class = class_of(topic);
        if let Some(at) = self.send(
            t,
            relay,
            leaf,
            class,
            Purpose::Push,
            bytes,
            w,
            false,
            Some(m),
        ) {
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
            self.metrics.digest_pulls += self.floods[m as usize].weight;
            self.pull(m, leaf, relay);
        }
    }

    fn pull(&mut self, m: u32, leaf: u32, relay: u32) {
        let f = &self.floods[m as usize];
        let (class, w) = (class_of(f.topic), f.weight);
        let now = self.engine.now;
        if let Some(at) = self.send(
            now,
            leaf,
            relay,
            class,
            Purpose::Push,
            SMALL_RPC,
            w,
            false,
            Some(m),
        ) {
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
            let bytes = self.cfg.topic_frame[topic];
            let t = now + self.nodes[leaf as usize].cap.pace(now, bytes as f64);
            if let Some(at) = self.send(
                t,
                leaf,
                relay,
                class,
                Purpose::Push,
                bytes,
                w,
                false,
                Some(m),
            ) {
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
        let t = self.verify(relay, m);
        let f = &mut self.floods[m as usize];
        f.cells.set(relay, SIGNED);
        f.copies[1] += 1.0;
        let known = self.accept(m, relay, t);
        if self.floods[m as usize].snapshot && known {
            return;
        }
        self.forward(relay, m, t, leaf);
        self.push_to_leaves(relay, m, t);
    }

    /// A new lease reports its high-water mark; the Leaf pulls what it missed from
    /// the relay's 60 s ring buffer.
    pub fn catch_up(&mut self, leaf: u32, relay: u32) {
        let mut recent = std::mem::take(&mut self.nodes[relay as usize].recent);
        recent.retain(|&m| self.floods[m as usize].open);
        for i in 0..self.live.len() + recent.len() {
            let m = match self.live.get(i) {
                Some(&m) => m,
                None => recent[i - self.live.len()],
            };
            let topic = self.floods[m as usize].topic;
            if self.covered(leaf, topic) && !self.seen(m, leaf) && self.seen(m, relay) {
                self.pull(m, leaf, relay);
            }
        }
        self.nodes[relay as usize].recent = recent;
    }

    pub fn on_flood_end(&mut self, m: u32) {
        self.live.retain(|&x| x != m);
        let phase = self.phase(self.floods[m as usize].t0);
        let f = &mut self.floods[m as usize];
        f.open = false;
        let cells = std::mem::replace(&mut f.cells, Cells::Dense(Vec::new(), Vec::new()));
        f.fallback = Vec::new();
        f.holders = Vec::new();
        let (t0, probe, origin) = (f.t0, f.probe, f.origin);
        let Cells::Dense(state, head) = cells else {
            return;
        };
        if probe != Probe::Background {
            for (x, node) in self.nodes.iter().enumerate() {
                if !node.up || !node.settled(t0) || x == origin as usize {
                    continue;
                }
                let ok = state[x] & (SEEN | LATE) == SEEN;
                let d = &mut self.metrics;
                let (all, healing, after) = if probe == Probe::App {
                    if node.old && phase != Phase::Healing {
                        d.app_delivery_legacy.add(ok);
                    }
                    (
                        &mut d.app_delivery,
                        &mut d.app_delivery_healing,
                        &mut d.app_delivery_after,
                    )
                } else {
                    (
                        &mut d.rev_delivery,
                        &mut d.rev_delivery_healing,
                        &mut d.rev_delivery_after,
                    )
                };
                match phase {
                    Phase::Before => all.add(ok),
                    Phase::Healing => healing.add(ok),
                    Phase::After => {
                        all.add(ok);
                        after.add(ok);
                    }
                }
            }
        }
        if phase != Phase::Healing {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, Faults, Scenario};

    fn sim(scenario: Scenario, legacy: f64) -> Sim {
        let mut c = Config::new(scenario, 60);
        c.faults = Faults::Clean;
        c.single_sig = SingleSig::Send;
        c.legacy_fraction = legacy;
        Sim::new(c)
    }

    #[test]
    fn only_a_pair_of_capable_nodes_exchanges_single_signature_frames() {
        let mut s = sim(Scenario::P0p1, 0.5);
        let old: Vec<u32> = (0..60).filter(|&x| s.nodes[x as usize].old).collect();
        let new: Vec<u32> = (0..60).filter(|&x| !s.nodes[x as usize].old).collect();
        let full = TOPIC_FRAME[APP];
        s.start_flood(old[0], APP, 1.0, Probe::Background, 0, false);
        assert_eq!(s.payload_frame(0, old[0], new[0]), Some((full, false)));
        assert_eq!(s.payload_frame(0, old[0], old[1]), Some((full, false)));
        s.start_flood(new[0], APP, 1.0, Probe::Background, 0, false);
        let stripped = Some((full - OUTER_SIG, true));
        assert_eq!(s.payload_frame(1, new[0], new[1]), stripped);
        assert_eq!(s.payload_frame(1, new[0], old[0]), Some((full, false)));
        // A relay that holds only the stripped copy cannot serve a legacy node.
        assert_eq!(s.payload_frame(1, new[1], old[0]), None);
        assert_eq!(s.metrics.single_sig_unservable, 1);
    }

    #[test]
    fn full_eager_sets_stop_at_the_x0x_ceiling() {
        let mut s = sim(Scenario::Step2, 0.0);
        s.maintain(0, APP);
        assert_eq!(s.eager_count(0, APP), FULL_EAGER);
        let lazy = s.nodes[0].links.iter().find(|l| !l.is_eager(APP));
        let lazy = lazy.map(|l| l.peer).expect("more links than eager slots");
        s.graft(0, lazy, APP);
        assert_eq!(s.eager_count(0, APP), FULL_EAGER);
    }

    #[test]
    fn duplicates_never_prune_the_last_eager_peer() {
        let mut s = sim(Scenario::Step2, 0.0);
        s.maintain(0, APP);
        s.start_flood(1, APP, 1.0, Probe::Background, 0, false);
        for l in s.nodes[0].links.clone() {
            s.prune_duplicate(0, 0, l.peer, APP);
        }
        assert_eq!(s.eager_count(0, APP), 1);
    }

    fn eager_peers(s: &Sim, x: u32) -> Vec<u32> {
        let on = |l: &&crate::sim::Link| l.is_eager(APP);
        s.mesh(x).iter().filter(on).map(|l| l.peer).collect()
    }

    #[test]
    fn a_wire_prune_of_the_last_eager_peer_promotes_another_one() {
        let mut s = sim(Scenario::Step2, 0.0);
        s.maintain(0, APP);
        let before = eager_peers(&s, 0);
        for &p in &before {
            s.on_wire_prune(0, p, APP);
        }
        let after = eager_peers(&s, 0);
        assert_eq!(after.len(), 1);
        assert!(!before.contains(&after[0]));
        // Every other peer cools down, so this one has to stay.
        let until = s.now_ms() + 1;
        for l in &mut s.nodes[0].links {
            l.backoff[APP] = until;
        }
        s.on_wire_prune(0, after[0], APP);
        assert_eq!(eager_peers(&s, 0), after);
    }

    #[test]
    fn a_pruned_peer_is_not_grafted_for_ten_seconds() {
        let mut s = sim(Scenario::Step2, 0.0);
        s.maintain(0, APP);
        let peer = eager_peers(&s, 0)[0];
        s.on_wire_prune(0, peer, APP);
        s.engine.now = PRUNE_BACKOFF - MS;
        s.graft(0, peer, APP);
        assert!(!eager_peers(&s, 0).contains(&peer));
        s.engine.now = PRUNE_BACKOFF;
        s.graft(0, peer, APP);
        assert!(eager_peers(&s, 0).contains(&peer));
    }

    #[test]
    fn a_first_arrival_does_not_promote_its_sender() {
        let mut s = sim(Scenario::Step2, 0.0);
        s.maintain(0, APP);
        let lazy = s.nodes[0].links.iter().find(|l| !l.is_eager(APP));
        let lazy = lazy.map(|l| l.peer).expect("a lazy peer");
        let before = eager_peers(&s, 0);
        s.start_flood(lazy, APP, 1.0, Probe::Background, 0, false);
        s.on_payload(0, 0, lazy, false);
        assert_eq!(eager_peers(&s, 0), before);
    }

    #[test]
    fn a_leaf_low_on_upload_tokens_announces_instead_of_pushing() {
        let run = |topic, spent| {
            let mut s = sim(Scenario::P0p1, 0.0);
            let leaf = 40;
            let from = s.mesh(leaf)[0].peer;
            s.nodes[leaf as usize].cap.spend(0, spent);
            s.start_flood(from, topic, 1.0, Probe::Background, 1, false);
            s.on_payload(0, leaf, from, false);
            (
                s.accounts[leaf as usize].eager_frames[topic],
                s.metrics.degraded,
            )
        };
        assert_eq!(run(IDENT, 0.0), (2.0, 0.0));
        assert_eq!(run(IDENT, 200_000.0), (0.0, 1.0));
        assert_eq!(run(REV3, 200_000.0), (2.0, 0.0));
    }

    #[test]
    fn a_snapshot_stops_at_informed_receivers_and_skips_an_empty_store() {
        let mut s = sim(Scenario::Step2, 0.0);
        s.publish_snapshot(0);
        assert!(s.floods.is_empty());
        for n in &mut s.nodes {
            n.revoked = 1;
        }
        s.nodes[50].revoked = 0;
        s.publish_snapshot(0);
        assert_eq!(s.floods.len(), 3);
        let peer = s.nodes[0].links[0].peer;
        s.on_payload(0, peer, 0, false);
        assert_eq!(s.accounts[peer as usize].eager_frames[REV1], 0.0);
        s.on_payload(0, 50, 0, false);
        assert_eq!(s.nodes[50].revoked, 1);
    }

    #[test]
    fn a_wake_that_ends_stale_after_a_minute_counts_as_unresolved() {
        let mut s = sim(Scenario::P0p1, 0.0);
        for (x, awake) in [(20usize, 90), (21, 30)] {
            s.engine.now = 1_000 * SEC;
            s.nodes[x].since = (1_000 - awake) * SEC;
            s.nodes[x].wake_missing = 1;
            s.close_wake(x as u32);
        }
        assert_eq!(s.metrics.rev_waking_open, 1);
        assert_eq!(s.metrics.rev_waking_short, 1);
        // Never attached: the clock runs from the wake, not from zero.
        assert_eq!(s.metrics.rev_waking.max, 90 * SEC);
    }
}
