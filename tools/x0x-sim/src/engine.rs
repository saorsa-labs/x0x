//! Simulated clock, binary-heap event queue and trace hash.

use crate::rng::mix;
use std::cmp::Ordering;
use std::collections::BinaryHeap;

/// Event kinds. `a`, `b` and `c` in [`Event`] carry kind-specific indices.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    Publish,
    Payload,
    IHave,
    GraftTimer,
    Graft,
    Prune,
    AntiEntropy,
    FloodEnd,
    LeafPush,
    LeafDigest,
    PullTimer,
    Pull,
    LightPush,
    LightPushRetry,
    Down,
    Up,
    Stall,
    LinkDead,
    Break,
    Reconnect,
    Attached,
    Minute,
    Snapshot,
    AppPublish,
    Revoke,
    DmStart,
    DmArrive,
    DhtRefresh,
    DhtProbe,
    RevSync,
    RevSyncDone,
    Shock,
    TopologyCheck,
    WarmupEnd,
    /// One announcement frame with several message ids.
    IHaveBatch,
    Flush,
    RevSyncAsk,
    /// QUIC connection events, see `quic.rs`.
    Open,
    Pump,
    Acked,
    LostLate,
    Pto,
}

#[derive(Clone, Copy, Debug)]
pub struct Event {
    pub t: u64,
    seq: u64,
    pub a: u32,
    pub b: u32,
    pub c: u32,
    pub kind: Kind,
}

impl PartialEq for Event {
    fn eq(&self, o: &Self) -> bool {
        (self.t, self.seq) == (o.t, o.seq)
    }
}
impl Eq for Event {}
impl PartialOrd for Event {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}
impl Ord for Event {
    /// Reversed so the max-heap pops the earliest event; `seq` breaks ties.
    fn cmp(&self, o: &Self) -> Ordering {
        (o.t, o.seq).cmp(&(self.t, self.seq))
    }
}

#[derive(Default)]
pub struct Engine {
    heap: BinaryHeap<Event>,
    seq: u64,
    pub now: u64,
    pub hash: u64,
    pub events: u64,
}

impl Engine {
    pub fn at(&mut self, t: u64, kind: Kind, a: u32, b: u32, c: u32) {
        self.seq += 1;
        self.heap.push(Event {
            t: t.max(self.now),
            seq: self.seq,
            a,
            b,
            c,
            kind,
        });
    }

    /// Pops the next event no later than `end` and folds it into the trace hash.
    pub fn pop(&mut self, end: u64) -> Option<Event> {
        if self.heap.peek().is_none_or(|e| e.t > end) {
            return None;
        }
        let e = self.heap.pop()?;
        self.now = e.t;
        self.events += 1;
        self.hash = mix(self.hash ^ e.t)
            ^ mix((u64::from(e.a) << 32 | u64::from(e.b)) ^ self.hash.rotate_left(17))
            ^ (u64::from(e.c) << 8 | e.kind as u64);
        Some(e)
    }
}
