//! One QUIC connection direction: CUBIC window, fair stream sharing and loss recovery.
//!
//! `[C]` ant-quic 0.37.4: `congestion/cubic.rs`, `connection/mod.rs` and
//! `config/transport.rs`. All frames from one node to one peer share this state.
//!
//! A flight is the group of datagrams that the window admits at one instant. Its losses
//! and those of its ACK packets are drawn when it leaves; the sender learns of them one
//! round trip later. A frame that fits the free window and loses nothing costs one event.

use crate::engine::Kind;
use crate::frames::*;
use crate::metrics::{Class, Purpose};
use crate::rng::Rng;
use crate::sim::{stream, Sim};

/// Datagram size that the controller counts in.
const MTU: u32 = DATAGRAM as u32;
/// `14720.clamp(2 * 1200, 10 * 1200)`.
const INITIAL_WINDOW: u32 = 10 * MTU;
const MINIMUM_WINDOW: u32 = 2 * MTU;
const BETA_CUBIC: f64 = 0.7;
const C: f64 = 0.4;
const PACKET_THRESHOLD: usize = 3;
const TIMER_GRANULARITY: u64 = MS;
const MAX_ACK_DELAY: u64 = 25 * MS;
/// `persistent_congestion_threshold`, in PTOs.
const PERSISTENT_PTOS: u64 = 3;
/// Probe datagrams per PTO.
const PROBES: usize = 2;
const MAX_BACKOFF: u8 = 16;
/// Skipped frames that a sampled flood replays, so that the window follows the real mix of
/// frames and idle losses: on the link's first sample, and before every later one.
const REPLAY_FIRST: f64 = 32.0;
const REPLAY: f64 = 8.0;
/// More cuts in one idle period change nothing: the window is at its floor.
const MAX_IDLE_CUTS: u32 = 8;
/// Idle timeout of a connection without an overlay link.
const IDLE_TIMEOUT: u64 = 30 * SEC;
/// As in `queue.rs`: the processor-sharing delay diverges at full load.
const MAX_LOAD: f64 = 0.98;

pub const NIL: u32 = u32::MAX;

/// `congestion/cubic.rs`, in bytes and microseconds.
#[derive(Clone, Debug)]
pub struct Cubic {
    pub window: u32,
    ssthresh: u32,
    w_max: f64,
    k: f64,
    cwnd_inc: u32,
    recovery_start: Option<u64>,
}

impl Default for Cubic {
    fn default() -> Self {
        Self {
            window: INITIAL_WINDOW,
            ssthresh: u32::MAX,
            w_max: 0.0,
            k: 0.0,
            cwnd_inc: 0,
            recovery_start: None,
        }
    }
}

impl Cubic {
    pub fn packets(&self) -> u32 {
        self.window / MTU
    }

    fn slow_start(&self) -> bool {
        self.window < self.ssthresh
    }

    /// One acknowledged datagram. The caller leaves out application-limited ones.
    fn on_ack(&mut self, now: u64, sent: u64, rtt: u64) {
        if self.recovery_start.is_some_and(|r| sent <= r) {
            return;
        }
        if self.slow_start() {
            self.window = self.window.saturating_add(MTU);
            return;
        }
        let start = match self.recovery_start {
            Some(t) => t,
            None => {
                self.recovery_start = Some(now);
                self.w_max = f64::from(self.window);
                self.k = 0.0;
                now
            }
        };
        let mtu = f64::from(MTU);
        let (t, rtt) = (
            now.saturating_sub(start) as f64 / SEC as f64,
            rtt as f64 / SEC as f64,
        );
        let w_max = self.w_max / mtu;
        let w_cubic = (C * (t + rtt - self.k).powi(3) + w_max) * mtu;
        let slope = 3.0 * (1.0 - BETA_CUBIC) / (1.0 + BETA_CUBIC);
        let w_est = (w_max * BETA_CUBIC + slope * t / rtt) * mtu;
        let window = f64::from(self.window);
        let grown = if w_cubic < w_est {
            window.max(w_est.floor())
        } else if window < w_cubic.floor() {
            window + ((w_cubic - window) / window * mtu).floor()
        } else {
            window
        };
        // More than one MTU per ACK has the same effect as one.
        self.cwnd_inc += (grown - window).min(mtu) as u32;
        if self.cwnd_inc >= MTU {
            self.window += MTU;
            self.cwnd_inc = 0;
        }
    }

    /// A lost datagram that left at `sent`. One cut per recovery period.
    fn on_loss(&mut self, now: u64, sent: u64, persistent: bool) {
        if self.recovery_start.is_some_and(|r| sent <= r) {
            return;
        }
        self.recovery_start = Some(now);
        let window = f64::from(self.window);
        self.w_max = if window < self.w_max {
            window * (1.0 + BETA_CUBIC) / 2.0
        } else {
            window
        };
        self.ssthresh = ((self.w_max * BETA_CUBIC) as u32).max(MINIMUM_WINDOW);
        self.window = self.ssthresh;
        self.k = (self.w_max / f64::from(MTU) * (1.0 - BETA_CUBIC) / C).cbrt();
        self.cwnd_inc = (f64::from(self.cwnd_inc) * BETA_CUBIC) as u32;
        if persistent {
            self.recovery_start = None;
            self.w_max = f64::from(self.window);
            self.ssthresh = ((f64::from(self.window) * BETA_CUBIC) as u32).max(MINIMUM_WINDOW);
            self.cwnd_inc = 0;
            self.window = MINIMUM_WINDOW;
        }
    }
}

/// Fates of a flight's datagrams in order. Returns how many arrive, and how many of those
/// the sender has credited when an ACK first exposes a loss by the packet threshold. Every
/// second arrival brings an ACK, and so does an odd last one.
fn exposure(lost: impl Iterator<Item = bool>) -> (u32, Option<u32>) {
    let (mut arrived, mut hole, mut exposed) = (0u32, None, None);
    for (i, lost) in lost.enumerate() {
        if lost {
            hole = hole.or(Some(i));
            continue;
        }
        arrived += 1;
        if exposed.is_none() && hole.is_some_and(|h| i - h >= PACKET_THRESHOLD) {
            exposed = Some(arrived.next_multiple_of(2));
        }
    }
    (arrived, exposed.map(|e| e.min(arrived)))
}

/// Independent losses at a fixed rate, drawn as the distance to the next one.
struct Losses {
    /// `ln(1 - loss)`; 0 without loss.
    ln_keep: f64,
    clean: u64,
}

impl Losses {
    fn new(loss: f64, rng: &mut Rng) -> Self {
        let mut l = Self {
            ln_keep: if loss > 0.0 { (1.0 - loss).ln() } else { 0.0 },
            clean: u64::MAX,
        };
        l.draw(rng);
        l
    }

    fn draw(&mut self, rng: &mut Rng) {
        if self.ln_keep < 0.0 {
            self.clean = ((1.0 - rng.f64()).ln() / self.ln_keep) as u64;
        }
    }

    fn lost(&mut self, rng: &mut Rng) -> bool {
        if self.clean > 0 {
            self.clean -= 1;
            return false;
        }
        self.draw(rng);
        true
    }
}

/// The event that a complete frame raises at its receiver.
pub type Then = (Kind, u32, u32, u32);

/// One datagram of a frame, with what a retransmission of it costs.
#[derive(Clone, Copy, Debug)]
struct Packet {
    /// The stream whose data it carries, `NIL` when that data has already arrived.
    stream: u32,
    class: Class,
    purpose: Purpose,
    wire: f32,
    w: f32,
    injected: bool,
}

#[derive(Debug)]
struct Stream {
    id: u32,
    packet: Packet,
    /// Datagrams to send, and how many of them go out for the second time.
    left: u32,
    again: u32,
    missing: u32,
    /// Wait behind skipped frames.
    lag: u64,
    then: Option<Then>,
}

/// A datagram whose fate the sender does not know yet.
#[derive(Clone, Copy, Debug)]
struct Unacked {
    sent: u64,
    lost: bool,
    packet: Packet,
}

#[derive(Debug, Default)]
struct Active {
    streams: Vec<Stream>,
    next_id: u32,
    /// Datagrams of all streams that wait for the window.
    backlog: u32,
    /// Round-robin position of `send_fairness`.
    turn: usize,
    in_flight: u32,
    /// Flights whose ACK is on its way.
    flights: u32,
    unacked: Vec<Unacked>,
    /// Invalidates older PTO timers.
    timer: u32,
    last_sent: u64,
}

impl Active {
    /// Streams stay in the order of their ids.
    fn find(&self, id: u32) -> Option<usize> {
        self.streams.binary_search_by_key(&id, |s| s.id).ok()
    }

    /// Takes up to `n` datagrams, one per stream in turn.
    fn take(&mut self, n: u32) -> Vec<(Packet, bool)> {
        let n = n.min(self.backlog);
        let mut out = Vec::with_capacity(n as usize);
        while out.len() < n as usize {
            self.turn = (self.turn + 1) % self.streams.len();
            let s = &mut self.streams[self.turn];
            if s.left == 0 {
                continue;
            }
            s.left -= 1;
            self.backlog -= 1;
            let again = s.again > 0;
            s.again -= u32::from(again);
            out.push((s.packet, again));
        }
        out
    }

    fn requeue(&mut self, p: Packet) {
        if let Some(i) = self.find(p.stream) {
            let s = &mut self.streams[i];
            self.backlog += 1;
            s.left += 1;
            s.again += 1;
        }
    }
}

/// `[C]` `key_cache.rs`: the origin keys that one session has announced, and its ACKs.
#[derive(Clone, Debug, Default)]
pub struct KeySession {
    /// Bit per origin, for networks where every pair fits the node's cache.
    pub known: u128,
    /// Payloads received on the session, skipped ones included.
    pub heard: f64,
    /// Tick of the control flusher that already carries an ACK.
    pub ack_tick: u64,
}

pub struct Conn {
    from: u32,
    to: u32,
    /// Bumped when the slot is freed, so that old events miss.
    gen: u32,
    rtt: u32,
    cubic: Cubic,
    /// `rttvar`; `srtt` equals the constant round trip of the pair.
    var: u32,
    pto_count: u8,
    /// A dial without an overlay link ends with its last frame.
    ephemeral: bool,
    pub opened: u64,
    /// Last use; idle losses are applied up to here.
    touched: u64,
    /// Last frame of a sampled flood.
    sampled: Option<u64>,
    /// Clean frames in flight: when the ACK returns, and the datagrams.
    busy: Vec<(u64, u32)>,
    /// Skipped datagrams per microsecond, when that rate ends, and the ones waiting.
    rate: f32,
    rate_until: u64,
    waiting: f64,
    pub keys: KeySession,
    active: Option<Box<Active>>,
}

impl Conn {
    fn new(from: u32, to: u32, rtt: u64, opened: u64, ephemeral: bool) -> Self {
        Self {
            from,
            to,
            gen: 0,
            rtt: rtt as u32,
            cubic: Cubic::default(),
            // The handshake gave the first sample.
            var: rtt as u32 / 2,
            pto_count: 0,
            ephemeral,
            opened,
            touched: opened,
            sampled: None,
            busy: Vec::new(),
            rate: 0.0,
            rate_until: 0,
            waiting: 0.0,
            keys: KeySession::default(),
            active: None,
        }
    }

    fn pto(&self) -> u64 {
        u64::from(self.rtt) + (4 * u64::from(self.var)).max(TIMER_GRANULARITY) + MAX_ACK_DELAY
    }

    /// RFC 6298 with constant samples: the variance only decays.
    fn sample_rtt(&mut self, acks: u32) {
        for _ in 0..acks.min(32) {
            self.var = self.var / 4 * 3;
        }
    }

    /// Share of the window that skipped frames occupy.
    fn load(&self, now: u64) -> f64 {
        if self.rate_until <= now {
            return 0.0;
        }
        let load = f64::from(self.rate) * f64::from(self.rtt) / f64::from(self.cubic.packets());
        load.min(MAX_LOAD)
    }

    /// Moves the skipped backlog to `now`.
    fn advance(&mut self, now: u64) {
        let from = self.touched.min(now);
        if self.waiting <= 0.0 && self.rate_until <= from {
            return;
        }
        let arrived = f64::from(self.rate) * self.rate_until.min(now).saturating_sub(from) as f64;
        let drained = (now - from) as f64 * self.speed();
        self.waiting = (self.waiting + arrived - drained).max(0.0);
    }

    /// Datagrams per microsecond at the current window.
    fn speed(&self) -> f64 {
        f64::from(self.cubic.packets()) / f64::from(self.rtt.max(1))
    }

    fn free_window(&self, now: u64) -> u32 {
        let load = self.load(now);
        let window = (f64::from(self.cubic.packets()) * (1.0 - load)).max(1.0) as u32;
        let in_flight = |f: &&(u64, u32)| f.0 > now;
        let busy: u32 = self.busy.iter().filter(in_flight).map(|f| f.1).sum();
        let in_flight = self.active.as_ref().map_or(0, |a| a.in_flight);
        window.saturating_sub(busy + in_flight)
    }

    /// Applies the losses of `span` idle microseconds that end at `now`.
    fn age(&mut self, now: u64, span: u64, cuts_per_us: f64, rng: &mut Rng) {
        let expected = cuts_per_us * span as f64;
        if expected <= 0.0 {
            return;
        }
        // Poisson arrivals by their exponential gaps.
        let mut at = rng.exp(1.0);
        for _ in 0..MAX_IDLE_CUTS {
            if at >= expected {
                break;
            }
            let t = now - ((1.0 - at / expected) * span as f64) as u64;
            self.cubic.on_loss(t, t, false);
            at += rng.exp(1.0);
        }
    }

    /// Accounts for the `w - 1` skipped copies of a sampled frame: they load the link until
    /// its next sample, and the window has seen them.
    fn represent(&mut self, now: u64, f: &Frame, cuts_per_us: f64, loss: f64, rng: &mut Rng) {
        let w = f64::from(f.packet.w);
        let skipped = f64::from(f.packets) * (w - 1.0);
        let kept = f64::from(self.rate) * self.rate_until.saturating_sub(now) as f64;
        let span = f.gap.max(self.sampled.map_or(1, |t| now - t)).max(1);
        self.rate_until = self.rate_until.max(now + span);
        self.rate = ((kept + skipped) / (self.rate_until - now) as f64) as f32;
        let most = if self.sampled.is_none() {
            REPLAY_FIRST
        } else {
            REPLAY
        };
        self.sampled = Some(now);
        let every = ((span as f64 / w) as u64).min(now / REPLAY_FIRST as u64);
        let runs = (w - 1.0).ceil().min(most) as u64;
        let mut losses = Losses::new(loss, rng);
        let mut t = 0;
        for i in (1..=runs).rev() {
            t = t.max(now - i * every);
            self.age(t, every.min(t), cuts_per_us, rng);
            t = self.replay(t, f.packets, &mut losses, rng);
        }
        self.cubic.recovery_start = self.cubic.recovery_start.map(|r| r.min(now));
    }

    /// Runs one frame of `n` datagrams through the window without events. Returns its end.
    fn replay(&mut self, now: u64, n: u32, losses: &mut Losses, rng: &mut Rng) -> u64 {
        let load = self.load(self.rate_until.saturating_sub(1));
        let rtt = u64::from(self.rtt);
        let (mut t, mut left) = (now, n);
        for _ in 0..32 {
            let sent = left.min(self.cubic.packets());
            let (acked, exposed) = exposure((0..sent).map(|_| losses.lost(rng)));
            let lost = sent - acked;
            left -= sent;
            let more = left > 0 || (load > 0.0 && rng.chance(load));
            if more {
                let useful = if left > 0 { left } else { sent };
                // ACKs after the cut belong to the recovery period and add nothing.
                self.grow(t + rtt, t, exposed.unwrap_or(acked), useful);
            }
            if lost > 0 {
                self.cubic.on_loss(t + rtt, t, false);
                left += lost;
            }
            if left == 0 {
                break;
            }
            t += rtt;
        }
        t
    }

    /// Grows the window for `acked` datagrams while `backlog` more wait. In slow start
    /// every ACK releases two of them, later one; after that the sender is limited by the
    /// application and further ACKs do not count. Returns the backlog that is left.
    fn grow(&mut self, now: u64, sent: u64, acked: u32, mut backlog: u32) -> u32 {
        for _ in 0..acked {
            if backlog == 0 {
                break;
            }
            backlog = backlog.saturating_sub(if self.cubic.slow_start() { 2 } else { 1 });
            self.cubic.on_ack(now, sent, u64::from(self.rtt.max(1)));
        }
        backlog
    }
}

/// A flight whose ACK is on its way.
#[derive(Debug, Default)]
pub struct Flight {
    sent: u64,
    acked: u32,
    /// Of `acked`, those in the first ACK, and those up to the ACK that exposes a loss.
    first: u32,
    exposed: u32,
    /// Lost, with three or more later datagrams acknowledged.
    fast: Vec<Packet>,
    /// Lost, found by the time threshold.
    late: Vec<Packet>,
    /// After the last acknowledged datagram.
    tail: Vec<Unacked>,
}

/// A frame that leaves later than it was handed over.
pub struct Deferred {
    from: u32,
    to: u32,
    relayed: bool,
    frame: Frame,
}

#[derive(Clone, Copy)]
struct Frame {
    packet: Packet,
    packets: u32,
    gap: u64,
    then: Option<Then>,
}

/// Values that wait for an event, which names them by index.
#[derive(Debug, Default)]
pub struct Slab<T> {
    pub items: Vec<T>,
    free: Vec<u32>,
}

impl<T: Default> Slab<T> {
    pub fn insert(&mut self, item: T) -> u32 {
        if let Some(i) = self.free.pop() {
            self.items[i as usize] = item;
            return i;
        }
        self.items.push(item);
        self.items.len() as u32 - 1
    }

    pub fn take(&mut self, i: u32) -> T {
        self.free.push(i);
        std::mem::take(&mut self.items[i as usize])
    }
}

/// Connection slots and flights of the whole network.
#[derive(Default)]
pub struct Quic {
    pub conns: Vec<Conn>,
    free: Vec<u32>,
    flights: Slab<Flight>,
    deferred: Slab<Option<Deferred>>,
}

impl Quic {
    fn open(&mut self, conn: Conn) -> u32 {
        if let Some(c) = self.free.pop() {
            let gen = self.conns[c as usize].gen;
            self.conns[c as usize] = Conn { gen, ..conn };
            return c;
        }
        self.conns.push(conn);
        self.conns.len() as u32 - 1
    }
}

impl Sim {
    /// The connection of the overlay link or lease from `from` to `to`, if there is one.
    pub fn link_conn(&mut self, from: u32, to: u32) -> Option<u32> {
        let node = &self.nodes[from as usize];
        let mut links = node.links.iter().chain(&node.relays).chain(&node.leaves);
        let l = *links.find(|l| l.peer == to)?;
        if l.conn != NIL {
            return Some(l.conn);
        }
        let rtt = self.path_rtt(from, to, l.relayed);
        let opened = u64::from(l.since) * MS;
        let c = self.quic.open(Conn::new(from, to, rtt, opened, false));
        // Only the first entry owns the slot: a peer can have a link and a lease, and the
        // slot must be freed once.
        let node = &mut self.nodes[from as usize];
        let links = node.links.iter_mut().chain(&mut node.relays);
        if let Some(l) = links.chain(&mut node.leaves).find(|l| l.peer == to) {
            l.conn = c;
        }
        Some(c)
    }

    /// Ends a connection. Frames that have not left are lost with it.
    pub fn close_conn(&mut self, c: u32) {
        if c != NIL {
            let conn = &mut self.quic.conns[c as usize];
            conn.gen += 1;
            conn.active = None;
            self.quic.free.push(c);
        }
    }

    /// Whether a payload of flood `m` is still being written to `to`.
    pub fn is_sending(&self, m: u32, from: u32, to: u32) -> bool {
        let node = &self.nodes[from as usize];
        let mut links = node.links.iter().chain(&node.relays).chain(&node.leaves);
        let conn = links.find(|l| l.peer == to && l.conn != NIL);
        let active = conn.and_then(|l| self.quic.conns[l.conn as usize].active.as_ref());
        active.is_some_and(|a| {
            a.streams
                .iter()
                .any(|s| matches!(s.then, Some((Kind::Payload, x, _, _)) if x == m))
        })
    }

    /// Events per microsecond that cut the window of an idle link: a lost keepalive,
    /// SWIM datagram or beacon round.
    fn idle_cut_rate(&self, from: u32) -> f64 {
        let node = &self.nodes[from as usize];
        let swim = if node.full || node.old || !self.policy.bounded {
            2.0 * SWIM_PROBES_PER_S / node.links.len().max(1) as f64
        } else {
            0.0
        };
        let small = (swim + 1.0 / KEEPALIVE_S) * self.cfg.loss;
        let beacon = if self.policy.lookup {
            0.0
        } else {
            let datagrams = BEACON.div_ceil(DATAGRAM) as i32;
            (1.0 - (1.0 - self.cfg.loss).powi(datagrams)) / 60.0
        };
        (small + beacon) / SEC as f64
    }

    /// Hands a frame to the connection, now or at `start`.
    #[allow(clippy::too_many_arguments)]
    pub fn open_stream(
        &mut self,
        start: u64,
        from: u32,
        to: u32,
        relayed: bool,
        class: Class,
        purpose: Purpose,
        bytes: u64,
        w: f64,
        gap: u64,
        injected: bool,
        then: Option<Then>,
    ) {
        let packets = bytes.div_ceil(DATAGRAM).max(1) as u32;
        let frame = Frame {
            packet: Packet {
                stream: NIL,
                class,
                purpose,
                wire: bytes as f32 / packets as f32 + DATAGRAM_OVERHEAD as f32,
                w: w as f32,
                injected,
            },
            packets,
            gap,
            then,
        };
        // A verify takes less than a millisecond; only longer waits need an event.
        if start <= self.engine.now + MS {
            self.enqueue(start, from, to, relayed, frame);
            return;
        }
        let d = Some(Deferred {
            from,
            to,
            relayed,
            frame,
        });
        let i = self.quic.deferred.insert(d);
        self.engine.at(start, Kind::Open, i, 0, 0);
    }

    pub fn on_open(&mut self, i: u32) {
        if let Some(d) = self.quic.deferred.take(i) {
            if self.nodes[d.from as usize].up {
                self.enqueue(self.engine.now, d.from, d.to, d.relayed, d.frame);
            }
        }
    }

    fn enqueue(&mut self, start: u64, from: u32, to: u32, relayed: bool, f: Frame) {
        let now = self.engine.now;
        let start = start.max(now);
        let c = match self.link_conn(from, to) {
            Some(c) => c,
            None => {
                let rtt = self.path_rtt(from, to, relayed);
                self.quic.open(Conn::new(from, to, rtt, now, true))
            }
        };
        let loss = self.cfg.loss;
        let cuts = self.idle_cut_rate(from);
        let rng = stream(&mut self.rng, &mut self.rev_rng, f.packet.class);
        let conn = &mut self.quic.conns[c as usize];
        conn.advance(now);
        if f.packet.w > 1.0 {
            conn.represent(now, &f, cuts, loss, rng);
        } else if conn.active.is_none() {
            conn.age(now, now.saturating_sub(conn.touched), cuts, rng);
        }
        conn.touched = now;
        let lag = (conn.waiting / conn.speed()) as u64;
        let losses = Losses::new(loss, rng);
        let clean = conn.active.is_none()
            && f.packets <= conn.free_window(now)
            && losses.clean > u64::from(f.packets);
        if clean {
            let load = conn.load(now);
            if load > 0.0 && rng.chance(load) {
                conn.grow(now, now, f.packets, f.packets);
            }
            conn.sample_rtt(f.packets.div_ceil(2));
            let wire = f64::from(f.packets) * f64::from(f.packet.wire);
            let depart = self.depart(c, start, wire, f.packet.class);
            let conn = &mut self.quic.conns[c as usize];
            conn.busy.retain(|b| b.0 > now);
            let ack = depart + u64::from(conn.rtt) + ack_delay(f.packets);
            conn.busy.push((ack, f.packets));
            let arrive = depart + u64::from(conn.rtt) / 2 + lag;
            if conn.ephemeral {
                self.close_conn(c);
            }
            if let Some((kind, x, y, z)) = f.then {
                self.engine.at(arrive, kind, x, y, z);
            }
            return;
        }
        let a = conn.active.get_or_insert_with(Box::default);
        let id = a.next_id;
        a.next_id += 1;
        a.backlog += f.packets;
        a.streams.push(Stream {
            id,
            packet: Packet {
                stream: id,
                ..f.packet
            },
            left: f.packets,
            again: 0,
            missing: f.packets,
            lag,
            then: f.then,
        });
        self.pump(c, start, losses);
    }

    /// Puts datagrams on the uplink and returns when the last one leaves. A receiver that
    /// is stalled answers nothing, so its flight repeats until it is back.
    fn depart(&mut self, c: u32, start: u64, wire: f64, class: Class) -> u64 {
        let now = self.engine.now;
        let conn = &self.quic.conns[c as usize];
        let (from, to, half, pto) = (conn.from, conn.to, u64::from(conn.rtt) / 2, conn.pto());
        let service = self.airtime(wire);
        let rng = stream(&mut self.rng, &mut self.rev_rng, class);
        let sender = &mut self.nodes[from as usize];
        let clear = sender.uplink.push(now, service, rng);
        let depart = clear.max(start.max(sender.stall_until) + service as u64);
        let stall = self.nodes[to as usize].stall_until;
        if depart + half >= stall {
            return depart;
        }
        let held = stall - depart;
        let rng = stream(&mut self.rng, &mut self.rev_rng, class);
        let backoff = held.min(6 * SEC) as f64 / 2.0;
        let again = stall + (rng.f64() * backoff) as u64;
        let conn = &mut self.quic.conns[c as usize];
        conn.cubic.on_loss(now, now, held > PERSISTENT_PTOS * pto);
        again
    }

    /// Sends what the window admits.
    fn pump(&mut self, c: u32, start: u64, losses: Losses) {
        let now = self.engine.now;
        let conn = &mut self.quic.conns[c as usize];
        let room = conn.free_window(now);
        let gen = conn.gen;
        let acked = conn.busy.iter().map(|b| b.0).filter(|t| *t > now).min();
        let Some(a) = conn.active.as_mut() else {
            return;
        };
        if a.backlog > 0 && room > 0 {
            let packets = a.take(room);
            self.launch(c, start, packets, losses);
        } else if a.backlog > 0 && a.flights == 0 && a.unacked.is_empty() {
            // Clean frames fill the window; they need no event of their own.
            self.engine.at(acked.unwrap_or(now), Kind::Pump, c, gen, 0);
        }
        self.settle(c);
    }

    pub fn on_pump(&mut self, c: u32, gen: u32) {
        if self.quic.conns[c as usize].gen == gen {
            self.resume(c);
        }
    }

    fn resume(&mut self, c: u32) {
        let class = self.quic.conns[c as usize]
            .active
            .as_ref()
            .and_then(|a| a.streams.first())
            .map_or(Class::Overlay, |s| s.packet.class);
        let rng = stream(&mut self.rng, &mut self.rev_rng, class);
        let losses = Losses::new(self.cfg.loss, rng);
        self.pump(c, self.engine.now, losses);
    }

    /// Arms the PTO when no ACK is on its way, and retires a connection without work.
    fn settle(&mut self, c: u32) {
        let conn = &mut self.quic.conns[c as usize];
        let (gen, backoff, pto) = (conn.gen, conn.pto_count.min(MAX_BACKOFF), conn.pto());
        let Some(a) = conn.active.as_mut() else {
            return;
        };
        if a.flights > 0 {
            return;
        }
        if !a.unacked.is_empty() {
            a.timer += 1;
            let t = a.last_sent + (pto << backoff);
            self.engine.at(t, Kind::Pto, c, gen, a.timer);
        } else if a.streams.is_empty() {
            conn.active = None;
            if conn.ephemeral {
                self.close_conn(c);
            }
        }
    }

    fn launch(&mut self, c: u32, start: u64, packets: Vec<(Packet, bool)>, mut losses: Losses) {
        let n = packets.len();
        let class = packets[0].0.class;
        let wire = packets.iter().map(|(p, _)| f64::from(p.wire)).sum();
        let conn = &self.quic.conns[c as usize];
        let (from, to, gen, rtt) = (conn.from, conn.to, conn.gen, u64::from(conn.rtt));
        for (p, again) in &packets {
            if *again {
                self.charge_again(from, to, p);
            }
        }
        let depart = self.depart(c, start, wire, class);
        let up = self.nodes[to as usize].up;
        let rng = stream(&mut self.rng, &mut self.rev_rng, class);
        let lost: Vec<bool> = packets.iter().map(|_| losses.lost(rng) || !up).collect();
        // Every second datagram brings an ACK, and so does an odd last one. An ACK covers
        // all that came before it, so only the last surviving one matters.
        let delivered = lost.iter().filter(|l| !**l).count();
        let mut covered = delivered;
        while covered > 0 && losses.lost(rng) {
            covered -= if covered % 2 == 1 { 1 } else { 2 };
        }
        // Index of the `covered`-th delivered datagram.
        let last = covered
            .checked_sub(1)
            .and_then(|k| (0..n).filter(|&i| !lost[i]).nth(k));
        let acked = covered as u32;
        // What a lost ACK covered is credited by the next one.
        let mut credited = |mut by: u32| {
            while by < acked && losses.lost(rng) {
                by += 2;
            }
            by.min(acked)
        };
        let first = credited(2);
        let known = last.map_or(0, |l| l + 1);
        let exposed = match exposure(lost[..known].iter().copied()).1 {
            Some(e) if e > first => credited(e),
            Some(_) => first,
            None => acked,
        };
        let mut f = Flight {
            sent: depart,
            acked,
            first,
            exposed,
            ..Flight::default()
        };
        let conn = &mut self.quic.conns[c as usize];
        let Some(a) = conn.active.as_mut() else {
            return;
        };
        a.in_flight += n as u32;
        a.last_sent = a.last_sent.max(depart);
        a.timer += 1;
        for (i, (&(mut p, _), &lost)) in packets.iter().zip(&lost).enumerate() {
            if !lost {
                if let Some(j) = a.find(p.stream) {
                    let s = &mut a.streams[j];
                    s.missing -= 1;
                    if s.missing == 0 {
                        if let Some((kind, x, y, z)) = s.then {
                            let t = depart + rtt / 2 + s.lag;
                            self.engine.at(t, kind, x, y, z);
                        }
                        a.streams.remove(j);
                    }
                }
                p.stream = NIL;
            }
            match last {
                Some(l) if i <= l => {
                    if lost && l - i >= PACKET_THRESHOLD {
                        f.fast.push(p);
                    } else if lost {
                        f.late.push(p);
                    }
                }
                _ => f.tail.push(Unacked {
                    sent: depart,
                    lost,
                    packet: p,
                }),
            }
        }
        if last.is_none() {
            a.unacked.append(&mut f.tail);
            return;
        }
        a.flights += 1;
        let i = self.quic.flights.insert(f);
        let t = depart + rtt + ack_delay(n as u32);
        self.engine.at(t, Kind::Acked, i, c, gen);
    }

    /// Counts a datagram that is sent for the second time.
    fn charge_again(&mut self, from: u32, to: u32, p: &Packet) {
        let wire = f64::from(p.wire) * f64::from(p.w);
        self.charge(from, to, p.class, p.purpose, 0.0, wire, true);
        if p.injected {
            self.accounts[from as usize].injected += wire;
        }
    }

    /// The ACKs of a flight arrive.
    pub fn on_acked(&mut self, i: u32, c: u32, gen: u32) {
        let mut f = self.quic.flights.take(i);
        let now = self.engine.now;
        let conn = &mut self.quic.conns[c as usize];
        if conn.gen != gen {
            return;
        }
        conn.advance(now);
        conn.touched = now;
        let persistent = u64::from(conn.pto_count) > PERSISTENT_PTOS;
        conn.pto_count = 0;
        conn.sample_rtt(f.acked.div_ceil(2));
        let busy_link = conn.load(now) > 0.0;
        let Some(a) = conn.active.as_mut() else {
            return;
        };
        let late = !f.late.is_empty();
        // Late losses keep the flight open until the time threshold.
        a.flights -= u32::from(!late);
        a.timer += 1;
        a.in_flight -= f.acked + f.fast.len() as u32;
        let backlog = a.backlog + if busy_link { f.acked } else { 0 };
        let fast = !f.fast.is_empty();
        let mut overtaken = None;
        a.unacked.retain(|u| {
            let known = u.sent < f.sent;
            if known && u.lost {
                overtaken = overtaken.max(Some(u.sent));
                f.fast.push(u.packet);
            }
            a.in_flight -= u32::from(known);
            !known
        });
        for p in f.fast.drain(..) {
            a.requeue(p);
        }
        a.unacked.append(&mut f.tail);
        // `[C]` `on_ack_received` credits the datagrams of one ACK and then looks for losses.
        // The first ACK exposes those of earlier flights. After a cut, the other ACKs of the
        // flight fall into the recovery period.
        let backlog = conn.grow(now, f.sent, f.first, backlog);
        if let Some(sent) = overtaken {
            conn.cubic.on_loss(now, sent, persistent);
        }
        let backlog = conn.grow(now, f.sent, f.exposed - f.first, backlog);
        if fast {
            conn.cubic
                .on_loss(now, f.sent, persistent && overtaken.is_none());
        }
        conn.grow(now, f.sent, f.acked - f.exposed, backlog);
        if late {
            let wait = (u64::from(conn.rtt) / 8).max(TIMER_GRANULARITY);
            let i = self.quic.flights.insert(f);
            self.engine.at(now + wait, Kind::LostLate, i, c, gen);
        }
        self.resume(c);
    }

    /// The time threshold declares the rest of a flight's losses.
    pub fn on_lost_late(&mut self, i: u32, c: u32, gen: u32) {
        let f = self.quic.flights.take(i);
        let now = self.engine.now;
        let conn = &mut self.quic.conns[c as usize];
        if conn.gen != gen {
            return;
        }
        if let Some(a) = conn.active.as_mut() {
            a.flights -= 1;
            a.in_flight -= f.late.len() as u32;
            for p in f.late {
                a.requeue(p);
            }
        }
        conn.cubic.on_loss(now, f.sent, false);
        self.resume(c);
    }

    /// No ACK came back: probe with the oldest data, whatever the window says.
    pub fn on_pto(&mut self, c: u32, gen: u32, timer: u32) {
        let conn = &mut self.quic.conns[c as usize];
        if conn.gen != gen {
            return;
        }
        let Some(a) = conn.active.as_mut() else {
            return;
        };
        if a.timer != timer || a.unacked.is_empty() {
            return;
        }
        if conn.ephemeral && self.engine.now > conn.touched + IDLE_TIMEOUT {
            self.close_conn(c);
            return;
        }
        conn.pto_count = conn.pto_count.saturating_add(1);
        let mut probes = Vec::with_capacity(PROBES);
        // Data that an earlier probe took is not sent again before that probe's own.
        let open = |u: &&mut Unacked| u.packet.stream != NIL;
        for u in a.unacked.iter_mut().filter(open).take(PROBES) {
            probes.push((u.packet, true));
            u.packet.stream = NIL;
        }
        if probes.is_empty() {
            probes.push((a.unacked[0].packet, true));
        }
        let class = probes[0].0.class;
        let rng = stream(&mut self.rng, &mut self.rev_rng, class);
        let losses = Losses::new(self.cfg.loss, rng);
        self.launch(c, self.engine.now, probes, losses);
        self.settle(c);
    }
}

/// `[C]` A single datagram waits for `max_ack_delay`; a second one is acknowledged at once.
fn ack_delay(packets: u32) -> u64 {
    if packets == 1 {
        MAX_ACK_DELAY
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::rng::mix;

    fn lossy() -> Sim {
        let mut s = Sim::new(Config::t1(true));
        s.engine = crate::engine::Engine::default();
        s
    }

    #[test]
    fn an_ack_keeps_the_backlog_of_skipped_frames() {
        let mut s = lossy();
        let to = s.nodes[5].links[0].peer;
        let c = s.link_conn(5, to).unwrap();
        let conn = &mut s.quic.conns[c as usize];
        (conn.touched, conn.rate_until) = (0, SEC);
        conn.rate = 3.0 * conn.speed() as f32;
        let expected = 2.0 * conn.speed() * SEC as f64;
        let gen = conn.gen;
        conn.active = Some(Box::new(Active {
            flights: 1,
            ..Active::default()
        }));
        let i = s.quic.flights.insert(Flight::default());
        s.engine.now = SEC;
        s.on_acked(i, c, gen);
        let waiting = s.quic.conns[c as usize].waiting;
        assert!((waiting / expected - 1.0).abs() < 1e-3, "{waiting}");
    }

    /// Hands `count` payloads of `bytes` to one link after `idle` and returns their delays.
    fn burst(seed: u64, count: u32, bytes: u64, idle: u64) -> Vec<u64> {
        let mut s = lossy();
        s.rng = Rng::new(mix(seed));
        s.engine.now = idle;
        let to = s.nodes[5].links[0].peer;
        let (class, p) = (Class::Identity, Purpose::Payload);
        for i in 0..count {
            let then = Some((Kind::DmArrive, i, 0, 0));
            s.send(idle, 5, to, class, p, bytes, 1.0, false, None, then);
        }
        let mut done = Vec::new();
        while let Some(e) = s.engine.pop(idle + 60 * SEC) {
            match e.kind {
                Kind::DmArrive => done.push(e.t - idle),
                Kind::Acked => s.on_acked(e.a, e.b, e.c),
                Kind::LostLate => s.on_lost_late(e.a, e.b, e.c),
                Kind::Pto => s.on_pto(e.a, e.b, e.c),
                Kind::Pump => s.on_pump(e.a, e.b),
                other => panic!("unexpected {other:?}"),
            }
        }
        assert_eq!(done.len(), count as usize);
        assert!(s.quic.conns.iter().all(|c| c.active.is_none()));
        done
    }

    #[test]
    fn acknowledged_clean_frames_free_the_window_while_traffic_continues() {
        let mut s = lossy();
        s.cfg.loss = 0.0;
        let to = s.nodes[5].links[0].peer;
        let (class, p) = (Class::Identity, Purpose::Payload);
        let c = s.link_conn(5, to).unwrap() as usize;
        // One datagram every half round trip never has more than five in flight.
        for i in 0..40 {
            s.engine.now = i * 10 * MS;
            let then = Some((Kind::DmArrive, 0, 0, 0));
            s.send(s.engine.now, 5, to, class, p, 100, 1.0, false, None, then);
            assert!(s.quic.conns[c].active.is_none(), "frame {i} waited");
        }
        assert!(s.quic.conns[c].free_window(s.engine.now) >= 5);
    }

    #[test]
    fn cubic_follows_the_crate_constants() {
        let mut c = Cubic::default();
        assert_eq!(c.window, 12_000);
        c.on_ack(1, 0, 20 * MS);
        assert_eq!(c.window, 13_200);
        c.on_loss(100, 50, false);
        assert_eq!(c.window, 9_240);
        // One cut per recovery period.
        c.on_loss(101, 60, false);
        assert_eq!(c.window, 9_240);
        // Fast convergence: the new `w_max` is 85% of the window.
        c.on_loss(200, 150, false);
        assert_eq!(c.w_max, 9_240.0 * 0.85);
        for t in 3..20 {
            c.on_loss(t * 100, t * 100, false);
        }
        assert_eq!(c.window, MINIMUM_WINDOW);
    }

    /// The first datagram of a flight is lost and nothing after it.
    fn first_lost() -> Losses {
        Losses {
            ln_keep: -1e-15,
            clean: 0,
        }
    }

    #[test]
    fn only_acks_up_to_the_one_that_exposes_a_loss_grow_the_window() {
        assert_eq!(exposure([false; 5].into_iter()), (5, None));
        let lost = |at: usize, n: usize| exposure((0..n).map(|i| i == at));
        assert_eq!(lost(0, 10), (9, Some(4)));
        assert_eq!(lost(4, 10), (9, Some(8)));
        // An odd last arrival brings its own ACK.
        assert_eq!(lost(6, 10), (9, Some(9)));
        // Fewer than three later datagrams: the time threshold finds it.
        assert_eq!(lost(7, 10), (9, None));

        let mut s = lossy();
        s.cfg.loss = 0.0;
        let to = s.nodes[5].links[0].peer;
        let c = s.link_conn(5, to).unwrap();
        let packet = Packet {
            stream: 0,
            class: Class::Identity,
            purpose: Purpose::Payload,
            wire: 1_240.0,
            w: 1.0,
            injected: false,
        };
        s.quic.conns[c as usize].active = Some(Box::new(Active {
            streams: vec![Stream {
                id: 0,
                packet,
                left: 75,
                again: 0,
                missing: 75,
                lag: 0,
                then: None,
            }],
            backlog: 75,
            ..Active::default()
        }));
        s.pump(c, 0, first_lost());
        let e = s.engine.pop(SEC).expect("the ACK of the flight");
        assert_eq!(e.kind, Kind::Acked);
        s.on_acked(e.a, e.b, e.c);
        // Ten datagrams grow to fourteen, and the cut leaves 70% of that.
        let cubic = &s.quic.conns[c as usize].cubic;
        assert_eq!((cubic.w_max, cubic.window), (16_800.0, 11_760));

        let mut conn = Conn::new(5, to, 20 * MS, 0, false);
        conn.replay(0, 75, &mut first_lost(), &mut Rng::new(1));
        assert_eq!(conn.cubic.w_max, 16_800.0);
    }

    #[test]
    fn a_mixed_flight_occupies_the_uplink_for_all_its_bytes() {
        let ack_after = |sizes: [u64; 2]| {
            let mut s = lossy();
            s.cfg.loss = 0.0;
            let to = s.nodes[5].links[0].peer;
            let (class, p) = (Class::Identity, Purpose::Payload);
            let c = s.link_conn(5, to).unwrap() as usize;
            // Block the window, so that both frames leave in one flight.
            s.quic.conns[c].busy.push((SEC, 10));
            for bytes in sizes {
                s.send(0, 5, to, class, p, bytes, 1.0, false, None, None);
            }
            s.engine = crate::engine::Engine::default();
            s.engine.now = SEC;
            s.on_pump(c as u32, s.quic.conns[c].gen);
            let e = s.engine.pop(2 * SEC).expect("the ACK of the flight");
            e.t - SEC
        };
        let mixed = ack_after([80, 5 * DATAGRAM]);
        assert_eq!(mixed, ack_after([5 * DATAGRAM, 80]));
        let small = ack_after([80, 80]);
        let extra = lossy().airtime((5 * DATAGRAM - 80) as f64) as u64;
        assert!(
            extra > 0 && mixed > small + extra,
            "{mixed} {small} {extra}"
        );
    }

    #[test]
    fn a_clean_link_delivers_a_large_frame_in_slow_start_rounds() {
        let mut s = lossy();
        s.cfg.loss = 0.0;
        let to = s.nodes[5].links[0].peer;
        let then = Some((Kind::DmArrive, 0, 0, 0));
        let (class, p) = (Class::Identity, Purpose::Payload);
        s.send(0, 5, to, class, p, 15 * DATAGRAM, 1.0, false, None, then);
        let mut at = 0;
        while let Some(e) = s.engine.pop(SEC) {
            match e.kind {
                Kind::DmArrive => at = e.t,
                Kind::Acked => s.on_acked(e.a, e.b, e.c),
                other => panic!("unexpected {other:?}"),
            }
        }
        // Ten datagrams, then five more a round trip later.
        assert!((30 * MS..31 * MS).contains(&at), "{at}");
    }

    #[test]
    fn one_isolated_frame_under_loss_takes_about_fifty_milliseconds() {
        let mut all: Vec<u64> = (0..2_000)
            .flat_map(|s| burst(s, 1, 15 * DATAGRAM, 0))
            .collect();
        all.sort_unstable();
        let mean = all.iter().sum::<u64>() / all.len() as u64;
        assert!((30 * MS..60 * MS).contains(&mean), "{mean}");
        assert!(all[1_800] < 100 * MS, "{}", all[1_800]);
    }

    #[test]
    fn five_concurrent_frames_under_loss_outlast_the_fallback_graft_timer() {
        let late = |idle| {
            let runs = (0..500).map(|s| burst(s, 5, 15 * DATAGRAM, idle));
            let runs: Vec<Vec<u64>> = runs.collect();
            // Fair sharing drains the streams together, near the end of the burst.
            let first: u64 = runs.iter().map(|r| r[0]).sum();
            let last: u64 = runs.iter().map(|r| r[4]).sum();
            assert!(first * 2 > last, "{first} {last}");
            runs.iter().filter(|r| r[4] > GRAFT_FALLBACK).count()
        };
        // The window decides: fresh, after the ten minutes between two T1 heartbeats, and
        // at its floor after an hour.
        let late = [late(0), late(600 * SEC), late(3_600 * SEC)];
        println!("bursts of 500 that last over 120 ms: {late:?}");
        assert!(late[0] < late[1] && late[1] < late[2], "{late:?}");
        // At the floor, most of them.
        assert!(late[2] > 250, "{late:?}");
    }

    #[test]
    fn idle_losses_shrink_the_window_to_its_floor() {
        let mut s = lossy();
        let to = s.nodes[5].links[0].peer;
        let c = s.link_conn(5, to).expect("a link") as usize;
        s.engine.now = 3_600 * SEC;
        let (class, p) = (Class::Identity, Purpose::Repair);
        s.send(s.engine.now, 5, to, class, p, 80, 1.0, false, None, None);
        assert_eq!(s.quic.conns[c].cubic.window, MINIMUM_WINDOW);
    }

    #[test]
    fn a_link_and_a_lease_to_one_peer_do_not_share_a_slot() {
        let mut s = lossy();
        let leaf = (2..45).find(|&x| {
            let n = &s.nodes[x];
            n.relays
                .iter()
                .any(|r| n.links.iter().any(|l| l.peer == r.peer))
        });
        let leaf = leaf.expect("a Leaf that links to its relay") as u32;
        let relay = s.nodes[leaf as usize].relays[0].peer;
        assert!(s.link_conn(leaf, relay).is_some());
        let own = s.nodes[leaf as usize].relays[0].conn;
        assert_eq!(own, NIL);
    }
}
