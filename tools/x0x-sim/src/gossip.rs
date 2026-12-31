//! PlumTree floods and leaf delivery (relay push, digest, pull, LightPush).

use crate::config::{is_critical, is_discovery, is_revocation, SingleSig};
use crate::engine::Kind;
use crate::frames::*;
use crate::metrics::{Class, Frame, Purpose, PLAN_CLASSES};
use crate::quic::NIL;
use crate::rng::{mix, Rng};
use crate::sim::{class_of, stream, Phase, Sim, BACKUP, BUDGET, STANDBY};
use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};

const SEEN: u8 = 1;
const PENDING: u8 = 2;
/// Holds a copy that still carries the origin's outer signature.
const SIGNED: u8 = 4;
const LATE: u8 = 8;
/// Waits for a flush to Wave 2 sessions, and to the others.
const QUEUED: [u8; 2] = [16, 32];
/// Tags the sender of a payload event whose outer signature was dropped.
const STRIPPED: u32 = 1 << 31;
/// Tags the peer of a `GraftTimer` event armed for a fallback advertiser.
const FALLBACK: u32 = 1 << 31;

/// Lists in `Cells`: the peer of the armed graft timer with its fallbacks behind it, and
/// peers that are known to hold the message.
const GRAFTS: usize = 0;
const HOLDS: usize = 1;

/// Flush timers of a node, as indices into `Node::announce`.
pub const SLOTS: usize = 3;
const CRITICAL: usize = 0;
const NORMAL: usize = 1;
/// Signed frames to sessions without Wave 2.
const LEGACY: usize = 2;

/// A message that waits for a flush.
#[derive(Clone)]
pub struct Announce {
    m: u32,
    ready: u64,
    /// Eager peers that did not get the payload because the upload cap was low.
    withheld: Vec<u32>,
}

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

/// Per-node flags and the heads of the node's two peer lists.
enum Cells {
    Dense(Vec<u8>, Vec<[u32; 2]>),
    /// For snapshots that stop at informed receivers and so reach few nodes.
    Sparse(HashMap<u32, (u8, [u32; 2]), BuildHasherDefault<IdHasher>>),
}

impl Cells {
    fn flags(&self, x: u32) -> u8 {
        match self {
            Self::Dense(state, _) => state[x as usize],
            Self::Sparse(map) => map.get(&x).map_or(0, |c| c.0),
        }
    }

    fn head(&self, x: u32, list: usize) -> u32 {
        match self {
            Self::Dense(_, head) => head[x as usize][list],
            Self::Sparse(map) => map.get(&x).map_or(NIL, |c| c.1[list]),
        }
    }

    fn cell(&mut self, x: u32) -> (&mut u8, &mut [u32; 2]) {
        match self {
            Self::Dense(state, head) => (&mut state[x as usize], &mut head[x as usize]),
            Self::Sparse(map) => {
                let c = map.entry(x).or_insert((0, [NIL; 2]));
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
    /// Entries of the lists in `cells`: a peer and the next entry.
    peers: Vec<(u32, u32)>,
    /// Nodes that hold the message, for sparse floods.
    holders: Vec<u32>,
    open: bool,
    copies: [f64; 2],
    first: [f64; 2],
}

impl Flood {
    fn list(&self, x: u32, list: usize) -> impl Iterator<Item = u32> + '_ {
        let mut at = self.cells.head(x, list);
        std::iter::from_fn(move || {
            let (peer, next) = *self.peers.get(at as usize)?;
            at = next;
            Some(peer)
        })
    }

    fn enlist(&mut self, x: u32, list: usize, peer: u32) {
        self.peers.push((peer, self.cells.head(x, list)));
        self.cells.cell(x).1[list] = self.peers.len() as u32 - 1;
    }

    /// Like `enlist`, at the end of the list.
    fn append(&mut self, x: u32, list: usize, peer: u32) {
        let new = self.peers.len() as u32;
        self.peers.push((peer, NIL));
        let mut at = self.cells.head(x, list);
        if at == NIL {
            self.cells.cell(x).1[list] = new;
            return;
        }
        while self.peers[at as usize].1 != NIL {
            at = self.peers[at as usize].1;
        }
        self.peers[at as usize].1 = new;
    }

    /// Notes that `peer` holds the message, while a flush of `x` can still use that.
    fn note_holder(&mut self, x: u32, peer: u32) {
        if self.cells.flags(x) & (SEEN | QUEUED[0] | QUEUED[1]) != SEEN {
            self.enlist(x, HOLDS, peer);
        }
    }
}

/// First tick at or after `t` of a timer whose node started at `start`.
fn tick(start: u64, t: u64, every: u64) -> u64 {
    let phase = start % every;
    phase + t.saturating_sub(phase).div_ceil(every) * every
}

/// Frames per message when `mean` messages share a tick on average.
fn shared(mean: f64) -> f64 {
    if mean > 1e-6 {
        -(-mean).exp_m1() / mean
    } else {
        1.0
    }
}

impl Sim {
    /// `[C]` `spawn_ihave_flusher` starts all its intervals at the start of the process, and
    /// nodes start at unrelated times. The offset is far longer than any interval, so each
    /// timer has a uniform phase while those of one node stay aligned.
    fn started_at(&self, x: u32) -> u64 {
        mix(mix(self.cfg.seed ^ 0x71c) ^ u64::from(x))
    }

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
            head.resize(n, [NIL; 2]);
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
            peers: Vec::new(),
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
    /// `None` when `from` holds only a stripped copy and `to` needs a signed one.
    fn payload_frame(&mut self, m: u32, from: u32, to: u32) -> Option<(u64, bool)> {
        let f = &self.floods[m as usize];
        let full = self.cfg.topic_frame[f.topic];
        let send = self.cfg.single_sig == SingleSig::Send && f.topic != GROUP;
        // Only a node that negotiated `CAP_SINGLE_SIG_V1` can send or read `SGSS`.
        if send && !self.nodes[from as usize].old && !self.nodes[to as usize].old {
            return Some((full - OUTER_SIG, true));
        }
        // A relay push can leave a stripped copy whatever the single-signature mode is, and
        // nobody but the origin can sign it again.
        if f.cells.flags(from) & SIGNED != 0 {
            return Some((full, false));
        }
        // The crate's counter exists only where `SGSS` is sent.
        if send {
            self.metrics.single_sig_unservable += 1;
        }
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
        let tag = if stripped { from | STRIPPED } else { from };
        let then = Some((Kind::Payload, m, to, tag));
        let p = Purpose::Payload;
        self.send(t, from, to, class, p, bytes, w, relayed, Some(m), then);
    }

    /// Whether the session is relayed, and whether it lacks Wave 2 control frames.
    fn session(&self, x: u32, peer: u32) -> (bool, bool) {
        let mut links = self.mesh(x).iter().chain(&self.nodes[x as usize].leaves);
        match links.find(|l| l.peer == peer) {
            Some(l) => (l.relayed, l.legacy),
            None => (
                false,
                self.nodes[x as usize].old || self.nodes[peer as usize].old,
            ),
        }
    }

    /// Sends a GRAFT or a wire PRUNE.
    fn send_control(&mut self, m: u32, from: u32, to: u32, kind: Kind) {
        let f = &self.floods[m as usize];
        let (topic, w) = (f.topic, f.weight);
        let (relayed, legacy) = self.session(from, to);
        let (frame, bytes, a) = match kind {
            // `[C]` Wire PRUNE needs a negotiated session.
            Kind::Prune if legacy => return,
            Kind::Prune => (Frame::Prune, PRUNE_OP, topic as u32),
            _ if legacy => (Frame::Graft, SIGNED_CONTROL + MESSAGE_ID, m),
            _ => (Frame::Graft, CONTROL_OP, m),
        };
        self.count_frame(from, topic, frame, bytes as f64 * w);
        let (now, class, p) = (self.engine.now, class_of(topic), Purpose::Repair);
        let then = Some((kind, a, to, from));
        self.send(now, from, to, class, p, bytes, w, relayed, Some(m), then);
    }

    // ---- IHAVE flushes ----

    /// Flush interval. `[C]` `critical_flush_notify` flushes Critical topics at once.
    fn flush_every(&self, slot: usize) -> u64 {
        [0, self.cfg.ihave_flush, COALESCE_LEGACY][slot]
    }

    fn flush_at(&self, x: u32, slot: usize, ready: u64) -> u64 {
        match self.flush_every(slot) {
            0 => ready,
            every => tick(self.started_at(x), ready, every),
        }
    }

    /// Queues `m` for the next flush of `slot` after `ready`.
    fn announce(&mut self, x: u32, slot: usize, m: u32, ready: u64, withheld: Vec<u32>) {
        let queued = QUEUED[usize::from(slot == LEGACY)];
        self.floods[m as usize].cells.set(x, queued);
        let queue = &mut self.nodes[x as usize].announce[slot];
        let first = queue.iter().all(|a| ready < a.ready);
        queue.push(Announce { m, ready, withheld });
        if first {
            let t = self.flush_at(x, slot, ready);
            self.engine.at(t, Kind::Flush, x, slot as u32, 0);
        }
    }

    /// `[C]` One flush tick. Wave 2 sessions get one unsigned frame per peer for all topics,
    /// the others one signed frame per topic. A Normal topic picks its lazy peers once per
    /// tick. Peers that already hold a message are left out.
    pub fn on_flush(&mut self, x: u32, slot: usize) {
        let now = self.engine.now;
        let queue = std::mem::take(&mut self.nodes[x as usize].announce[slot]);
        let (mut due, later): (Vec<_>, Vec<_>) = queue.into_iter().partition(|a| a.ready <= now);
        // With nothing due, an earlier message has left and the next flush is scheduled.
        if let (Some(t), false) = (later.iter().map(|a| a.ready).min(), due.is_empty()) {
            let t = self.flush_at(x, slot, t);
            self.engine.at(t, Kind::Flush, x, slot as u32, 0);
        }
        self.nodes[x as usize].announce[slot] = later;
        due.retain(|a| self.floods[a.m as usize].open);
        due.sort_by_key(|a| self.floods[a.m as usize].topic);
        // Peer, then topic and message in the order of `due`.
        let mut out: Vec<(u32, u32)> = Vec::new();
        let mut peers = Vec::new();
        let mut holders: Vec<u32> = Vec::new();
        let mut last = TOPICS;
        for a in &due {
            let topic = self.floods[a.m as usize].topic;
            if topic != last {
                last = topic;
                peers = self.lazy_peers(x, topic, slot);
            }
            let f = &mut self.floods[a.m as usize];
            f.cells.clear(x, QUEUED[usize::from(slot == LEGACY)]);
            holders.clear();
            holders.extend(f.list(x, HOLDS));
            let extra = a.withheld.iter().filter(|p| !peers.contains(p));
            for &p in peers.iter().chain(extra) {
                if p != f.origin && !holders.contains(&p) {
                    out.push((p, a.m));
                }
            }
        }
        out.sort_by_key(|o| o.0);
        let mut ids: Vec<u32> = Vec::new();
        for (i, &(p, m)) in out.iter().enumerate() {
            ids.push(m);
            let f = &self.floods[m as usize];
            let more = out.get(i + 1).is_some_and(|&(q, n)| {
                let g = &self.floods[n as usize];
                // The skipped copies of a sampled flood have their own neighbours.
                q == p
                    && f.weight <= 1.0
                    && g.weight <= 1.0
                    && (slot != LEGACY || f.topic == g.topic)
            });
            if !more {
                self.send_ihave(x, p, &ids, slot);
                ids.clear();
            }
        }
    }

    /// Announcement targets of one topic and tick.
    fn lazy_peers(&mut self, x: u32, topic: usize, slot: usize) -> Vec<u32> {
        let lazy = |l: &&crate::sim::Link| {
            !l.is_eager(topic) && l.legacy == (slot == LEGACY) && !self.covered(l.peer, topic)
        };
        let mut peers: Vec<u32> = self.mesh(x).iter().filter(lazy).map(|l| l.peer).collect();
        let node = &self.nodes[x as usize];
        let mut leaves = Vec::new();
        if self.policy.bounded && node.full {
            // A v1 lease of a Leaf on today's release is not a PlumTree link.
            let own = node.leaves.iter().filter(|l| self.uses_relays(l.peer));
            leaves.extend(own.filter(lazy).map(|l| l.peer));
        }
        if slot == NORMAL && peers.len() > D_LAZY {
            for i in 0..D_LAZY {
                let j = i + self.draws(topic).below(peers.len() - i);
                peers.swap(i, j);
            }
            peers.truncate(D_LAZY);
        }
        peers.append(&mut leaves);
        peers
    }

    /// Sends one announcement frame. `ids` are in topic order.
    fn send_ihave(&mut self, x: u32, to: u32, ids: &[u32], slot: usize) {
        let first = &self.floods[ids[0] as usize];
        let (topic, w) = (first.topic, first.weight);
        let head = if slot == LEGACY {
            SIGNED_CONTROL
        } else {
            CONTROL_HEAD + CONTROL_TOPIC
        } as f64;
        let mut frames = w;
        let mut parts: Vec<(usize, f64)> = Vec::new();
        if w > 1.0 {
            let per_tick = w / self.sample_gap[topic] * self.flush_every(slot) as f64;
            frames = (w * shared(per_tick)).max(1.0);
            parts.push((topic, head + MESSAGE_ID as f64 * w / frames));
        } else {
            for &m in ids {
                let topic = self.floods[m as usize].topic;
                match parts.last_mut() {
                    Some(p) if p.0 == topic => p.1 += MESSAGE_ID as f64,
                    Some(_) => parts.push((topic, (CONTROL_TOPIC + MESSAGE_ID) as f64)),
                    None => parts.push((topic, head + MESSAGE_ID as f64)),
                }
            }
        }
        for &(topic, bytes) in &parts {
            self.count_frame(x, topic, Frame::IHave, bytes * frames);
            self.metrics.ihave_bytes += bytes * frames;
            if slot == LEGACY {
                self.metrics.ihave_signed_bytes += bytes * frames;
            }
        }
        let parts: Vec<(Class, f64)> = parts.iter().map(|p| (class_of(p.0), p.1)).collect();
        let then = if let [m] = ids {
            (Kind::IHave, *m, to, x)
        } else {
            let batch = self.batches.insert(ids.to_vec());
            (Kind::IHaveBatch, batch, to, x)
        };
        let (now, relayed) = (self.engine.now, self.session(x, to).0);
        self.send_parts(
            now,
            x,
            to,
            &parts,
            Purpose::Repair,
            frames,
            relayed,
            Some(ids[0]),
            Some(then),
        );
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
        let last = link.pruned_at[topic];
        if last == 0 || now + 1 >= last + (WIRE_PRUNE_EVERY / MS) as u32 {
            self.mesh_mut(x)[i].pruned_at[topic] = now + 1;
            self.send_control(m, x, peer, Kind::Prune);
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
        let phase = (mix(self.started_at(x) ^ 0x3a) % u64::from(every)) as u32;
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

    /// Eager push to the topic's eager set; the rest waits for an `IHAVE` flush.
    fn forward(&mut self, x: u32, m: u32, t: u64, except: u32) {
        let topic = self.floods[m as usize].topic;
        self.maintain(x, topic);
        let mut eager = Vec::with_capacity(16);
        // Whether some lazy session has Wave 2, and whether some lacks it.
        let mut lazy = [false; 2];
        let node = &self.nodes[x as usize];
        let plane_d = self.policy.bounded && node.full;
        // A v1 lease of a Leaf on today's release is not a PlumTree link.
        let leaves = node
            .leaves
            .iter()
            .filter(|l| plane_d && self.uses_relays(l.peer));
        for l in self.mesh(x).iter().chain(leaves) {
            if l.peer == except || self.covered(l.peer, topic) {
                continue;
            }
            if l.is_eager(topic) {
                eager.push((l.peer, l.relayed, l.legacy));
            } else {
                lazy[usize::from(l.legacy)] = true;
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
        let mut withheld = [Vec::new(), Vec::new()];
        for &(p, relayed, legacy) in &eager {
            if degraded {
                withheld[usize::from(legacy)].push(p);
            } else {
                self.send_payload(m, x, p, t, relayed);
            }
            if sends_idontwant && !legacy {
                // IDONTWANT: counted as bytes only; it suppressed 0.6% of live pushes.
                let bytes = CONTROL_OP as f64;
                self.count_frame(x, topic, Frame::IDontWant, bytes * w);
                self.charge_pair(x, p, class_of(topic), Purpose::Repair, bytes, w);
            }
        }
        let wave2 = if is_critical(topic) { CRITICAL } else { NORMAL };
        for ((slot, lazy), withheld) in [wave2, LEGACY].into_iter().zip(lazy).zip(withheld) {
            if lazy || !withheld.is_empty() {
                self.announce(x, slot, m, t, withheld);
            }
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
            f.note_holder(x, from);
            let origin = f.origin;
            // `SGSS` carries no outer key.
            if tagged & STRIPPED == 0 {
                self.key_cache_reply(x, from, topic, origin, w);
            }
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

    /// Hello and Capabilities of a new session.
    pub fn key_cache_hello(&mut self, x: u32, to: u32) {
        // The start-up handshakes fall into the warmup.
        if self.engine.now > 0 {
            let bytes = KEY_CACHE_CONTROL as f64;
            self.count_frame(x, IDENT, Frame::KeyCache, 2.0 * bytes);
            self.charge_pair(x, to, Class::KeyCache, Purpose::Repair, bytes, 2.0);
        }
    }

    /// The ACK for the outer key of a gossip payload, once per session and origin. SIM-PLAN
    /// gates only control topics, so ACKs on other topics belong to the class of that topic.
    fn key_cache_reply(&mut self, x: u32, to: u32, topic: usize, origin: u32, w: f64) {
        let Some(c) = self.link_conn(x, to) else {
            return;
        };
        let class = match class_of(topic) {
            c if (c as usize) < PLAN_CLASSES => Class::KeyCache,
            c => c,
        };
        let now = self.engine.now;
        let n = self.cfg.n;
        // Every session and origin that competes for the node's cache.
        let pairs = self.mesh(x).len() * n;
        let exact = self.sample_p.iter().all(|p| *p >= 1.0);
        let at = tick(self.started_at(x), now, KEY_CACHE_TICK);
        let conn = &mut self.quic.conns[c as usize];
        if exact && n <= 128 && pairs <= KEY_CACHE_ENTRIES {
            let bit = 1u128 << origin;
            if conn.keys.known & bit != 0 {
                return;
            }
            conn.keys.known |= bit;
            let queued = std::mem::replace(&mut conn.keys.ack_tick, at) == at;
            let p = Purpose::Repair;
            if queued {
                let bytes = MESSAGE_ID as f64;
                self.count_frame(x, topic, Frame::KeyCache, bytes);
                self.charge(x, to, class, p, bytes, bytes, true);
                self.charge(to, x, class, p, bytes, bytes, false);
            } else {
                let bytes = KEY_CACHE_CONTROL;
                self.count_frame(x, topic, Frame::KeyCache, bytes as f64);
                let relayed = self.session(x, to).0;
                self.send(at, x, to, class, p, bytes, 1.0, relayed, None, None);
            }
            return;
        }
        // Origins are equally likely, so a session that heard `k` payloads misses a key with
        // probability `exp(-k / n)`, or more when the cache cannot hold every pair.
        let nodes = n as f64;
        let limit = -(1.0 - KEY_CACHE_ENTRIES as f64 / pairs as f64)
            .max(0.0)
            .ln();
        let acked = |k: f64| {
            let r = (k / nodes).min(limit);
            nodes * (1.0 - (-r).exp()) + (k - r * nodes) * (-r).exp()
        };
        let before = conn.keys.heard;
        conn.keys.heard += w;
        let new = acked(before + w) - acked(before);
        // The first minute of a session is too short for a rate.
        let age = (now - conn.opened).max(60 * SEC) as f64;
        let per_tick = new / w * (before + w) / age * KEY_CACHE_TICK as f64;
        let frames = new * shared(per_tick);
        if frames > 0.0 {
            let more = MESSAGE_ID as f64 * (new / frames - 1.0);
            let bytes = KEY_CACHE_CONTROL as f64 + more;
            self.count_frame(x, topic, Frame::KeyCache, bytes * frames);
            self.charge_pair(x, to, class, Purpose::Repair, bytes, frames);
        }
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

    pub fn graft_delay(&self, x: u32, peer: u32, topic: usize, base: u64) -> u64 {
        if !self.fixed(x) {
            return base;
        }
        // P1 #7: clamp(1.5 * SRTT + flush, 80 ms, 1 s). Critical topics have no flush
        // interval, so allow one fast tick.
        let slot = if is_critical(topic) { CRITICAL } else { NORMAL };
        let flush = self.flush_every(slot).max(FAST_TICK);
        (self.rtt(x, peer) * 3 / 2 + flush).clamp(GRAFT_PRIMARY, SEC)
    }

    fn arm_graft(&mut self, m: u32, x: u32, peer: u32, base: u64, tag: u32) {
        let topic = self.floods[m as usize].topic;
        let deadline = self.engine.now + self.graft_delay(x, peer, topic, base);
        let t = tick(self.started_at(x), deadline, FAST_TICK);
        self.engine.at(t, Kind::GraftTimer, m, x, peer | tag);
    }

    /// One announcement frame arrives at `x`.
    pub fn on_ihave(&mut self, ids: &[u32], x: u32, from: u32) {
        if !self.nodes[x as usize].up {
            return;
        }
        let is_new = |m: u32| {
            let f = &self.floods[m as usize];
            f.open && f.cells.flags(x) & SEEN == 0
        };
        if self.session(x, from).1 && ids.iter().any(|&m| is_new(m)) {
            self.verify(x, ids[0]);
        }
        for &m in ids {
            let f = &mut self.floods[m as usize];
            if !f.open {
                continue;
            }
            f.note_holder(x, from);
            if f.cells.flags(x) & SEEN != 0 {
                continue;
            }
            if f.cells.flags(x) & PENDING != 0 {
                let known = f.list(x, GRAFTS).any(|p| p == from);
                if !known && f.list(x, GRAFTS).count() <= MAX_FALLBACK_PEERS {
                    f.append(x, GRAFTS, from);
                }
                continue;
            }
            f.cells.set(x, PENDING);
            f.append(x, GRAFTS, from);
            let w = f.weight;
            if !self.nodes[x as usize].full {
                self.metrics.graft_armed += w;
            }
            self.arm_graft(m, x, from, GRAFT_PRIMARY, 0);
        }
    }

    pub fn on_graft_timer(&mut self, m: u32, x: u32, tagged: u32) {
        let peer = tagged & !FALLBACK;
        let f = &mut self.floods[m as usize];
        if !f.open || f.cells.flags(x) & SEEN != 0 || !self.nodes[x as usize].up {
            return;
        }
        let (topic, w) = (f.topic, f.weight);
        let armed = f.peers.get(f.cells.head(x, GRAFTS) as usize);
        f.cells.cell(x).1[GRAFTS] = armed.map_or(NIL, |e| e.1);
        let next = f.list(x, GRAFTS).next();
        if next.is_none() {
            f.cells.clear(x, PENDING);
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
        if let Some(q) = next {
            self.arm_graft(m, x, q, GRAFT_FALLBACK, FALLBACK);
        }
        self.graft(x, peer, topic);
        self.send_control(m, x, peer, Kind::Graft);
    }

    pub fn on_graft(&mut self, m: u32, x: u32, from: u32) {
        let f = &self.floods[m as usize];
        if !f.open || !self.nodes[x as usize].up || f.cells.flags(x) & SEEN == 0 {
            return;
        }
        let topic = f.topic;
        self.graft(x, from, topic);
        // `[C]` `claim_eager_reply_for_iwant`: one reply per peer and message at a time.
        if !self.is_sending(m, x, from) {
            let relayed = self.session(x, from).0;
            self.send_payload(m, x, from, self.engine.now, relayed);
        }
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
            let phase = mix(self.started_at(x) ^ 0xae);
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
                let (class, p) = (class_of(topic), Purpose::Push);
                let then = Some((Kind::LeafDigest, m, l.peer, x));
                let bytes = PUSH_DIGEST;
                self.send(t, x, l.peer, class, p, bytes, w, false, Some(m), then);
            } else {
                self.push_payload(m, x, l.peer, t);
            }
        }
    }

    fn push_payload(&mut self, m: u32, relay: u32, leaf: u32, t: u64) {
        let f = &self.floods[m as usize];
        let (topic, w) = (f.topic, f.weight);
        let signed = f.cells.flags(relay) & SIGNED != 0;
        // Topics without a registered inner-signature validator keep the outer one.
        let old = self.nodes[leaf as usize].old;
        let mut strip = self.policy.suppress_app && !old && topic != GROUP;
        if self.cfg.single_sig == SingleSig::Send && topic != GROUP && !signed {
            if old {
                self.metrics.single_sig_unservable += 1;
                return;
            }
            strip = true;
        }
        let bytes = self.cfg.topic_frame[topic] - if strip { OUTER_SIG } else { 0 };
        let tag = if strip { relay | STRIPPED } else { relay };
        let then = Some((Kind::LeafPush, m, leaf, tag));
        let (class, p) = (class_of(topic), Purpose::Push);
        self.send(t, relay, leaf, class, p, bytes, w, false, Some(m), then);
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
        let (now, p) = (self.engine.now, Purpose::Push);
        let then = Some((Kind::Pull, m, relay, leaf));
        self.send(
            now,
            leaf,
            relay,
            class,
            p,
            SMALL_RPC,
            w,
            false,
            Some(m),
            then,
        );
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
        let relays = &self.nodes[leaf as usize].relays;
        // Any relay that holds the Leaf's own message has acknowledged it.
        if attempt > 0 && relays.iter().any(|l| self.seen(m, l.peer)) {
            return;
        }
        let f = &self.floods[m as usize];
        let (topic, w) = (f.topic, f.weight);
        let mut t = self.engine.now;
        if !relays.is_empty() {
            let relay = relays[attempt % relays.len()].peer;
            let (class, p) = (class_of(topic), Purpose::Push);
            let bytes = self.cfg.topic_frame[topic];
            t += self.nodes[leaf as usize].cap.pace(t, bytes as f64);
            let then = Some((Kind::LightPush, m, relay, leaf));
            self.send(t, leaf, relay, class, p, bytes, w, false, Some(m), then);
        }
        let next = attempt as u32 + 1;
        self.engine
            .at(t + 2 * SEC, Kind::LightPushRetry, m, leaf, next);
    }

    pub fn on_light_push(&mut self, m: u32, relay: u32, leaf: u32) {
        let up = self.nodes[relay as usize].up;
        if !up || !self.floods[m as usize].open || self.seen(m, relay) {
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
        f.peers = Vec::new();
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
    fn a_leaf_with_a_stripped_push_cannot_repair_a_peer_that_needs_the_signature() {
        for (mode, counted) in [
            (SingleSig::Off, 0),
            (SingleSig::Accept, 0),
            (SingleSig::Send, 1),
        ] {
            let mut s = sim(Scenario::Step1, 0.5);
            s.cfg.single_sig = mode;
            // Anti-entropy of a legacy node asks an upgraded Leaf on its overlay links.
            let pair = (0..60u32).find_map(|x| {
                let node = |x: u32| &s.nodes[x as usize];
                let leaf = |p: &u32| !node(*p).old && s.covered(*p, APP);
                let peer = s.mesh(x).iter().map(|l| l.peer).find(leaf);
                peer.filter(|_| node(x).old).map(|p| (x, p))
            });
            let (old, leaf) = pair.expect("a legacy node linked to an upgraded Leaf");
            let origin = (0..60).find(|&x| x != old && x != leaf).unwrap();
            s.start_flood(origin, APP, 1.0, Probe::Background, 0, false);
            let relay = s.nodes[leaf as usize].relays[0].peer;
            s.on_payload(0, leaf, relay | STRIPPED, true);
            assert_eq!(s.floods[0].cells.flags(leaf) & (SEEN | SIGNED), SEEN);
            s.repair(0, APP, old, leaf);
            assert_eq!(s.accounts[leaf as usize].eager_frames[APP], 0.0);
            assert_eq!(s.metrics.single_sig_unservable, counted);
            // The origin's own copy is signed.
            let full = Some((TOPIC_FRAME[APP], false));
            assert_eq!(s.payload_frame(0, origin, old), full);
        }
    }

    #[test]
    fn timer_phases_cover_the_interval_and_change_with_the_seed() {
        let phases = |seed: u64, every: u64| -> Vec<u64> {
            let mut c = Config::t1(false);
            c.seed = seed;
            let s = Sim::new(c);
            (0..1_000)
                .map(|x| tick(s.started_at(x), 0, every))
                .collect()
        };
        for every in [FAST_TICK, COALESCE_LEGACY, KEY_CACHE_TICK, COALESCE_NORMAL] {
            let p = phases(1, every);
            assert!(p.iter().all(|&t| t < every));
            for tenth in 0..10 {
                let within = p.iter().filter(|&&t| t * 10 / every == tenth).count();
                assert!((60..150).contains(&within), "{every} {tenth} {within}");
            }
            assert_eq!(p, phases(1, every));
            let same = p.iter().zip(phases(2, every)).filter(|(a, b)| **a == *b);
            assert!(same.count() < 10);
        }
        // One start time drives every timer of a node.
        let fast = phases(1, FAST_TICK);
        for every in [COALESCE_LEGACY, COALESCE_NORMAL] {
            let aligned: Vec<u64> = phases(1, every).iter().map(|t| t % FAST_TICK).collect();
            assert_eq!(fast, aligned);
        }
    }

    #[test]
    fn fallback_grafts_go_to_other_advertisers_in_order_of_arrival() {
        let mut s = Sim::new(Config::t1(false));
        s.start_flood(1, MACHINE, 1.0, Probe::Background, 0, false);
        s.engine = crate::engine::Engine::default();
        let x = 20;
        for from in [5, 5, 6, 7, 5, 6] {
            s.on_ihave(&[0], x, from);
        }
        assert_eq!(s.floods[0].list(x, GRAFTS).collect::<Vec<_>>(), [5, 6, 7]);
        let mut fired = Vec::new();
        while let Some(e) = s.engine.pop(SEC) {
            if e.kind == Kind::GraftTimer {
                fired.push(e.c & !FALLBACK);
                s.on_graft_timer(e.a, e.b, e.c);
            }
        }
        assert_eq!(fired, [5, 6, 7]);
        assert_eq!(s.floods[0].cells.flags(x) & PENDING, 0);
    }

    #[test]
    fn a_wire_prune_on_one_topic_does_not_hold_back_another() {
        let mut s = Sim::new(Config::t1(false));
        let (x, peer) = (20u32, s.nodes[20].links[0].peer);
        for topic in [MACHINE, CAPS] {
            s.start_flood(1, topic, 1.0, Probe::Background, 0, false);
        }
        for (m, topic) in [(0, MACHINE), (1, CAPS)] {
            for l in &mut s.nodes[x as usize].links {
                l.eager &= !(1 << topic);
            }
            for _ in 0..2 {
                s.prune_duplicate(m, x, peer, topic);
            }
            let sent = s.accounts[x as usize].frames[topic][Frame::Prune as usize];
            assert_eq!(sent, PRUNE_OP as f64);
        }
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

    #[test]
    fn a_relay_with_a_stripped_copy_cannot_push_a_signed_one() {
        let mut s = sim(Scenario::Step1, 0.5);
        let is_old = |s: &Sim, x: u32| s.nodes[x as usize].old;
        let new: Vec<u32> = (0..60).filter(|&x| !is_old(&s, x)).collect();
        let (relay, origin) = (new[0], new[1]);
        let old = (12..60).find(|&x| is_old(&s, x)).expect("a legacy Leaf");
        let bytes = |s: &Sim| s.accounts[relay as usize].app_tx[Class::App as usize][2];
        let full = TOPIC_FRAME[APP] as f64;
        s.start_flood(origin, APP, 1.0, Probe::Background, 0, false);
        s.floods[0].cells.set(relay, SEEN);
        s.push_payload(0, relay, old, 0);
        assert_eq!((bytes(&s), s.metrics.single_sig_unservable), (0.0, 1));
        // The outer signature arrives with a later copy.
        s.floods[0].cells.set(relay, SIGNED);
        s.push_payload(0, relay, old, 0);
        assert_eq!((bytes(&s), s.metrics.single_sig_unservable), (full, 1));
    }

    #[test]
    fn a_v1_push_of_a_stripped_copy_stays_stripped() {
        let mut s = sim(Scenario::P0p1, 0.0);
        s.start_flood(1, APP, 1.0, Probe::Background, 0, false);
        s.engine = crate::engine::Engine::default();
        let leaf = s.nodes[0].leaves[0].peer;
        s.floods[0].cells.set(0, SEEN);
        s.push_payload(0, 0, leaf, 0);
        let sent = s.accounts[0].app_tx[Class::App as usize][2];
        assert_eq!(sent, (TOPIC_FRAME[APP] - OUTER_SIG) as f64);
        s.on_payload(0, leaf, STRIPPED, true);
        assert_eq!(s.floods[0].cells.flags(leaf) & SIGNED, 0);
    }

    #[test]
    fn a_flush_sends_one_frame_per_peer_and_critical_topics_reach_every_lazy_peer() {
        let mut c = Config::t1(false);
        c.leaf_cap_bytes_per_s = 0.0;
        let mut s = Sim::new(c);
        s.engine = crate::engine::Engine::default();
        let x = 20;
        for topic in [MACHINE, CAPS, MACHINE] {
            s.start_flood(x, topic, 1.0, Probe::Background, 0, false);
        }
        s.start_flood(x, IDENT, 1.0, Probe::Background, 0, false);
        assert_eq!(s.nodes[x as usize].announce[NORMAL].len(), 3);
        s.engine = crate::engine::Engine::default();
        s.engine.now = SEC / 2;
        s.on_flush(x, CRITICAL);
        let ihave =
            |s: &Sim, topic: usize| s.accounts[x as usize].frames[topic][Frame::IHave as usize];
        let lazy = s.nodes[x as usize].links.len() - LEAF_EAGER;
        assert_eq!(ihave(&s, IDENT), (lazy as u64 * CONTROL_OP) as f64);
        s.on_flush(x, NORMAL);
        // Two samples of six peers, one per topic; a peer in both gets one frame.
        let batches: Vec<&Vec<u32>> = s.batches.items.iter().filter(|b| !b.is_empty()).collect();
        assert_eq!(batches.len(), 6);
        assert!(batches.iter().all(|b| b.starts_with(&[0, 2])));
        let both = batches.iter().filter(|b| b.len() == 3).count() as u64;
        let bytes = (12 - both) * CONTROL_HEAD + 12 * CONTROL_TOPIC + 18 * MESSAGE_ID;
        assert_eq!(ihave(&s, MACHINE) + ihave(&s, CAPS), bytes as f64);
    }

    #[test]
    fn a_paced_message_does_not_delay_a_later_one() {
        let mut s = Sim::new(Config::t1(false));
        let x = 20;
        for _ in 0..2 {
            s.start_flood(x, IDENT, 1.0, Probe::Background, 0, false);
        }
        s.nodes[x as usize].announce = Default::default();
        s.engine = crate::engine::Engine::default();
        s.engine.now = SEC;
        for (m, ready) in [(0, SEC + 250 * MS), (1, SEC)] {
            s.announce(x, CRITICAL, m, ready, Vec::new());
        }
        let mut left = Vec::new();
        while let Some(e) = s.engine.pop(2 * SEC) {
            if matches!(e.kind, Kind::Flush) {
                s.on_flush(x, CRITICAL);
                left.push((s.engine.now, s.nodes[x as usize].announce[CRITICAL].len()));
            }
        }
        assert!(left[0].0 <= SEC + FAST_TICK && left[0].1 == 1);
        assert_eq!(left.last().map(|l| l.1), Some(0));
        assert_eq!(left.len(), 3);
    }

    #[test]
    fn concurrent_replies_on_a_lossy_link_trigger_fallback_grafts() {
        let run = |messages: u32| {
            let mut fallbacks = 0.0;
            for seed in 1..=40 {
                let mut c = Config::t1(true);
                c.seed = seed;
                let mut s = Sim::new(c);
                s.engine = crate::engine::Engine::default();
                // Ten idle minutes, as between two heartbeats.
                s.engine.now = 600 * SEC;
                let x = 20;
                let (p, q) = (s.nodes[x].links[0].peer, s.nodes[x].links[1].peer);
                let ids: Vec<u32> = (0..messages).collect();
                for &m in &ids {
                    s.start_flood(p, MACHINE, 1.0, Probe::Background, 0, false);
                    s.floods[m as usize].cells.set(q, SEEN | SIGNED);
                }
                s.engine = crate::engine::Engine::default();
                s.engine.now = 600 * SEC;
                s.nodes[p as usize].announce = Default::default();
                s.on_ihave(&ids, x as u32, p);
                s.on_ihave(&ids, x as u32, q);
                s.end = 602 * SEC;
                while let Some(e) = s.engine.pop(s.end) {
                    let fallback = e.kind == Kind::Graft && (e.b, e.c) == (q, x as u32);
                    fallbacks += f64::from(u8::from(fallback));
                    s.dispatch(e);
                }
                assert!(ids.iter().all(|&m| s.seen(m, x as u32)));
            }
            fallbacks / 40.0 / f64::from(messages)
        };
        let (alone, five) = (run(1), run(5));
        println!("fallback GRAFTs per message: {alone} alone, {five} in a burst of five");
        assert!(alone < 0.5 && five > 0.5, "{alone} {five}");
    }

    #[test]
    fn a_session_acknowledges_an_origin_key_once() {
        let mut s = Sim::new(Config::t1(false));
        s.engine = crate::engine::Engine::default();
        let (x, y) = (20u32, s.nodes[20].links[0].peer);
        let sent = |s: &Sim| {
            let rows = s.accounts[x as usize].frames.iter();
            rows.map(|r| r[Frame::KeyCache as usize]).sum::<f64>()
        };
        for _ in 0..3 {
            s.key_cache_reply(x, y, IDENT, 7, 1.0);
        }
        assert_eq!(sent(&s), KEY_CACHE_CONTROL as f64);
        // A second key before the tick shares the frame.
        s.key_cache_reply(x, y, IDENT, 8, 1.0);
        assert_eq!(sent(&s), (KEY_CACHE_CONTROL + MESSAGE_ID) as f64);
        // A new session starts without keys.
        let c = std::mem::replace(&mut s.nodes[x as usize].links[0].conn, NIL);
        s.close_conn(c);
        s.key_cache_reply(x, y, IDENT, 7, 1.0);
        assert_eq!(sent(&s), (2 * KEY_CACHE_CONTROL + MESSAGE_ID) as f64);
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
    fn a_snapshot_stops_at_informed_receivers() {
        let mut s = sim(Scenario::Step2, 0.0);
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
