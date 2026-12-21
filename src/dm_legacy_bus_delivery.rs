//! #2467 (0.64, measure only): legacy DM bus delivery-lane diagnostics.
//!
//! The legacy DM bus carries copies of DMs that a sender also publishes to
//! the recipient's per-recipient gossip inbox (as an ACK-timeout fallback),
//! plus DMs from senders that only use the bus. This module records, per
//! logical DM (DedupeKey = sender + request id), which lanes carried a
//! payload copy addressed to this node, and which lane carried the copy that
//! completed (delivered) it. It answers the 0.64 question "how many DMs were
//! delivered only via the bus?" without changing delivery, ACK or wire
//! behaviour.
//!
//! Counters are cumulative and monotonic:
//! - a completion on the bus lane with no inbox copy seen yet is pending;
//! - a later inbox copy of a pending bus-completed DM moves it to
//!   bus_and_inbox;
//! - once the settle window has passed since the bus completion with no
//!   inbox copy observed, the DM settles into bus_only_settled and is split
//!   by sender type: bus_only_sender_inbox_observed when this node has seen
//!   a payload from that sender on the inbox lane, otherwise
//!   bus_only_sender_no_inbox_observed (a proxy for a pre-inbox / legacy
//!   sender; a first-contact fallback rescue from an inbox-capable sender
//!   also lands here).
//!
//! Settling happens lazily whenever the tracker is touched or read. Memory is
//! bounded: at most LEGACY_BUS_TRACKED_DM_CAP DM entries and
//! LEGACY_BUS_TRACKED_SENDER_CAP sender entries. A poisoned mutex is
//! recovered rather than propagated, so diagnostics can never panic the
//! receive path.

use crate::dm::DedupeKey;
use serde::Serialize;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// How long after a bus-lane completion an inbox copy may still arrive
/// before the DM is counted as delivered only via the bus. The sender's
/// legacy bus fallback fires 2-10 s after its inbox publish, so 30 s leaves
/// margin for gossip propagation skew in either direction.
pub(crate) const LEGACY_BUS_SETTLE_WINDOW: Duration = Duration::from_secs(30);

/// Maximum number of logical DMs tracked at once.
pub(crate) const LEGACY_BUS_TRACKED_DM_CAP: usize = 10_000;

/// Maximum number of senders tracked for per-peer pre-inbox detection.
pub(crate) const LEGACY_BUS_TRACKED_SENDER_CAP: usize = 4_096;

/// Maximum per-peer rows included in a snapshot.
pub(crate) const LEGACY_BUS_PER_PEER_EXPORT_CAP: usize = 256;

/// Lane on which a DM payload copy arrived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DmArrivalLane {
    /// The recipient's per-recipient gossip inbox subscription.
    Inbox,
    /// The legacy DM bus.
    Bus,
}

#[derive(Debug, Clone, Copy)]
struct DmLaneEntry {
    sender: [u8; 32],
    seen_inbox: bool,
    seen_bus: bool,
    completed: bool,
    completed_on_bus: bool,
    settled: bool,
    last_touch: u64,
}

impl DmLaneEntry {
    fn new(sender: [u8; 32], clock: u64) -> Self {
        Self {
            sender,
            seen_inbox: false,
            seen_bus: false,
            completed: false,
            completed_on_bus: false,
            settled: false,
            last_touch: clock,
        }
    }

    /// Bus-completed, no inbox copy yet, not yet settled.
    fn pending_bus_only(&self) -> bool {
        self.completed && self.completed_on_bus && !self.seen_inbox && !self.settled
    }

    fn lru_key(&self, key: DedupeKey) -> (bool, u64, [u8; 32], [u8; 16]) {
        (
            self.pending_bus_only(),
            self.last_touch,
            key.sender_agent_id,
            key.request_id,
        )
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct SenderLaneEntry {
    inbox_payloads: u64,
    bus_payloads: u64,
    max_protocol_version: u16,
    bus_completed: u64,
    bus_only_settled: u64,
    last_touch: u64,
}

#[derive(Debug, Default)]
struct Counters {
    payload_copies_inbox: u64,
    payload_copies_bus: u64,
    completed_on_inbox: u64,
    completed_on_bus: u64,
    bus_and_inbox: u64,
    bus_only_settled: u64,
    bus_only_sender_inbox_observed: u64,
    bus_only_sender_no_inbox_observed: u64,
    entries_evicted: u64,
    bus_completed_evicted_unsettled: u64,
    senders_evicted: u64,
}

#[derive(Debug, Default)]
struct Inner {
    entries: HashMap<DedupeKey, DmLaneEntry>,
    entry_lru: BTreeSet<(bool, u64, [u8; 32], [u8; 16])>,
    senders: HashMap<[u8; 32], SenderLaneEntry>,
    sender_lru: BTreeSet<(u64, [u8; 32])>,
    pending_settle: VecDeque<(Instant, DedupeKey)>,
    /// Bus-completed DMs counted in bus_and_inbox because an inbox copy was
    /// seen (bounded by the entry table).
    bus_and_inbox_counted: HashSet<DedupeKey>,
    counters: Counters,
    clock: u64,
}

impl Inner {
    fn settle_due(&mut self, now: Instant, window: Duration) {
        while let Some((at, key)) = self.pending_settle.front().copied() {
            if now.saturating_duration_since(at) < window {
                break;
            }
            self.pending_settle.pop_front();
            let Some(entry) = self.entries.get_mut(&key) else {
                continue;
            };
            if !entry.pending_bus_only() {
                continue;
            }
            let old_lru = entry.lru_key(key);
            entry.settled = true;
            let new_lru = entry.lru_key(key);
            let sender = entry.sender;
            self.entry_lru.remove(&old_lru);
            self.entry_lru.insert(new_lru);
            self.count_settled(sender);
        }
    }

    fn count_settled(&mut self, sender: [u8; 32]) {
        self.counters.bus_only_settled = self.counters.bus_only_settled.saturating_add(1);
        let inbox_observed = self
            .senders
            .get(&sender)
            .is_some_and(|row| row.inbox_payloads > 0);
        if inbox_observed {
            self.counters.bus_only_sender_inbox_observed = self
                .counters
                .bus_only_sender_inbox_observed
                .saturating_add(1);
        } else {
            self.counters.bus_only_sender_no_inbox_observed = self
                .counters
                .bus_only_sender_no_inbox_observed
                .saturating_add(1);
        }
        if let Some(row) = self.senders.get_mut(&sender) {
            row.bus_only_settled = row.bus_only_settled.saturating_add(1);
        }
    }

    fn touch_sender(
        &mut self,
        sender: [u8; 32],
        lane: DmArrivalLane,
        protocol_version: u16,
        clock: u64,
    ) {
        if let Some(row) = self.senders.get_mut(&sender) {
            self.sender_lru.remove(&(row.last_touch, sender));
            row.last_touch = clock;
            row.max_protocol_version = row.max_protocol_version.max(protocol_version);
            match lane {
                DmArrivalLane::Inbox => row.inbox_payloads = row.inbox_payloads.saturating_add(1),
                DmArrivalLane::Bus => row.bus_payloads = row.bus_payloads.saturating_add(1),
            }
            self.sender_lru.insert((clock, sender));
            return;
        }
        if self.senders.len() >= LEGACY_BUS_TRACKED_SENDER_CAP {
            if let Some((_, victim)) = self.sender_lru.pop_first() {
                self.senders.remove(&victim);
                self.counters.senders_evicted = self.counters.senders_evicted.saturating_add(1);
            }
        }
        let mut row = SenderLaneEntry {
            max_protocol_version: protocol_version,
            last_touch: clock,
            ..SenderLaneEntry::default()
        };
        match lane {
            DmArrivalLane::Inbox => row.inbox_payloads = 1,
            DmArrivalLane::Bus => row.bus_payloads = 1,
        }
        self.senders.insert(sender, row);
        self.sender_lru.insert((clock, sender));
    }

    /// Finalise and drop one entry: a pending bus-only DM is settled first
    /// so eviction does not lose it from the cumulative counters.
    fn evict(&mut self, key: &DedupeKey) {
        let Some(entry) = self.entries.remove(key) else {
            return;
        };
        self.entry_lru.remove(&entry.lru_key(*key));
        self.bus_and_inbox_counted.remove(key);
        self.counters.entries_evicted = self.counters.entries_evicted.saturating_add(1);
        if entry.pending_bus_only() {
            self.counters.bus_completed_evicted_unsettled = self
                .counters
                .bus_completed_evicted_unsettled
                .saturating_add(1);
            self.count_settled(entry.sender);
        }
    }

    fn make_room_for_entry(&mut self, now: Instant, window: Duration) {
        if self.entries.len() < LEGACY_BUS_TRACKED_DM_CAP {
            return;
        }
        self.settle_due(now, window);
        if self.entries.len() < LEGACY_BUS_TRACKED_DM_CAP {
            return;
        }
        // `entry_lru` orders non-pending entries before pending bus-only
        // entries, stalest first within each class.
        if let Some((_, _, sender_agent_id, request_id)) = self.entry_lru.first().copied() {
            let key = DedupeKey {
                sender_agent_id,
                request_id,
            };
            self.evict(&key);
        }
    }
}

/// Snapshot of the #2467 legacy bus delivery diagnostics.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct LegacyBusDeliverySnapshot {
    /// Settle window in milliseconds.
    pub settle_window_ms: u64,
    /// Payload copies observed on the inbox lane (duplicates included).
    pub payload_copies_inbox: u64,
    /// Payload copies observed on the legacy bus lane (duplicates included).
    pub payload_copies_bus: u64,
    /// Logical DMs whose completing copy arrived on the inbox lane.
    pub completed_on_inbox: u64,
    /// Logical DMs whose completing copy arrived on the legacy bus.
    pub completed_on_bus: u64,
    /// Bus-completed DMs for which an inbox copy was also observed, plus
    /// inbox-completed DMs for which a bus copy was also observed.
    pub bus_and_inbox: u64,
    /// DMs completed on the bus with no inbox copy observed within the
    /// settle window (delivered only via the bus).
    pub bus_only_settled: u64,
    /// bus_only_settled split: the sender had been seen on the inbox lane.
    pub bus_only_sender_inbox_observed: u64,
    /// bus_only_settled split: no inbox-lane payload from the sender had
    /// been observed (pre-inbox / legacy sender proxy).
    pub bus_only_sender_no_inbox_observed: u64,
    /// Bus-completed DMs still inside the settle window with no inbox copy.
    pub bus_completed_unsettled: u64,
    /// DM entries currently tracked.
    pub tracked_dms: usize,
    /// DM entry capacity.
    pub tracked_dm_capacity: usize,
    /// DM entries dropped to stay within capacity.
    pub entries_evicted: u64,
    /// Bus-completed, not-yet-settled DM entries dropped before their
    /// settle window elapsed (counted as settled at eviction).
    pub bus_completed_evicted_unsettled: u64,
    /// Senders currently tracked.
    pub tracked_senders: usize,
    /// Sender entries dropped to stay within capacity.
    pub senders_evicted: u64,
    /// Per-sender lane observation for pre-inbox detection (bounded).
    pub per_peer: Vec<LegacyBusSenderRow>,
}

/// Per-sender row for pre-inbox daemon detection (#2467).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct LegacyBusSenderRow {
    /// Sender agent id, hex.
    pub sender: String,
    /// Payload copies from this sender observed on the inbox lane.
    pub inbox_payloads: u64,
    /// Payload copies from this sender observed on the legacy bus.
    pub bus_payloads: u64,
    /// Highest DM protocol version seen on a payload from this sender.
    pub max_protocol_version: u16,
    /// DMs from this sender completed on the legacy bus.
    pub bus_completed: u64,
    /// DMs from this sender settled as delivered only via the bus.
    pub bus_only_settled: u64,
    /// True when no inbox-lane payload from this sender has been observed.
    pub no_inbox_observed: bool,
}

/// Bounded tracker for #2467 legacy bus delivery diagnostics.
#[derive(Debug, Default)]
pub(crate) struct LegacyBusDeliveryTracker {
    inner: Mutex<Inner>,
    #[cfg(test)]
    settle_window_override: Mutex<Option<Duration>>,
}

impl LegacyBusDeliveryTracker {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn settle_window(&self) -> Duration {
        #[cfg(test)]
        {
            let guard = self
                .settle_window_override
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(window) = *guard {
                return window;
            }
        }
        LEGACY_BUS_SETTLE_WINDOW
    }

    #[cfg(test)]
    pub(crate) fn set_settle_window_for_test(&self, window: Duration) {
        let mut guard = self
            .settle_window_override
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some(window);
    }

    #[cfg(test)]
    pub(crate) fn poison_for_test(&self) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = self.inner.lock();
            panic!("poison legacy bus delivery tracker");
        }));
    }

    /// Record a payload copy addressed to this node on lane.
    pub(crate) fn observe_payload(
        &self,
        key: DedupeKey,
        lane: DmArrivalLane,
        protocol_version: u16,
    ) {
        let now = Instant::now();
        let window = self.settle_window();
        let mut inner = self.lock();
        inner.settle_due(now, window);
        inner.clock = inner.clock.saturating_add(1);
        let clock = inner.clock;
        match lane {
            DmArrivalLane::Inbox => {
                inner.counters.payload_copies_inbox =
                    inner.counters.payload_copies_inbox.saturating_add(1);
            }
            DmArrivalLane::Bus => {
                inner.counters.payload_copies_bus =
                    inner.counters.payload_copies_bus.saturating_add(1);
            }
        }
        inner.touch_sender(key.sender_agent_id, lane, protocol_version, clock);

        if !inner.entries.contains_key(&key) {
            inner.make_room_for_entry(now, window);
            let entry = DmLaneEntry::new(key.sender_agent_id, clock);
            let lru = entry.lru_key(key);
            inner.entries.insert(key, entry);
            inner.entry_lru.insert(lru);
        }
        let mut newly_both_lanes = false;
        let mut lru_update = None;
        if let Some(entry) = inner.entries.get_mut(&key) {
            let old_lru = entry.lru_key(key);
            entry.last_touch = clock;
            match lane {
                DmArrivalLane::Bus => {
                    if !entry.seen_bus {
                        entry.seen_bus = true;
                        // A bus copy of a DM already completed on the inbox
                        // lane means both lanes carried it.
                        newly_both_lanes =
                            entry.completed && !entry.completed_on_bus && entry.seen_inbox;
                    }
                }
                DmArrivalLane::Inbox => {
                    if !entry.seen_inbox {
                        entry.seen_inbox = true;
                        newly_both_lanes =
                            entry.completed && entry.completed_on_bus && !entry.settled;
                    }
                }
            }
            let new_lru = entry.lru_key(key);
            if new_lru != old_lru {
                lru_update = Some((old_lru, new_lru));
            }
        }
        if let Some((old_lru, new_lru)) = lru_update {
            inner.entry_lru.remove(&old_lru);
            inner.entry_lru.insert(new_lru);
        }
        if newly_both_lanes && !inner.bus_and_inbox_counted.contains(&key) {
            inner.bus_and_inbox_counted.insert(key);
            inner.counters.bus_and_inbox = inner.counters.bus_and_inbox.saturating_add(1);
        }
    }

    /// Record that the copy on lane completed (delivered) this logical DM.
    /// Only the first completion counts.
    pub(crate) fn record_completion(&self, key: DedupeKey, lane: DmArrivalLane) {
        let now = Instant::now();
        let window = self.settle_window();
        let mut inner = self.lock();
        inner.settle_due(now, window);
        inner.clock = inner.clock.saturating_add(1);
        let clock = inner.clock;
        if !inner.entries.contains_key(&key) {
            // Observation precedes completion, so a missing entry was
            // evicted; re-create it with the completing lane.
            inner.make_room_for_entry(now, window);
            let mut entry = DmLaneEntry::new(key.sender_agent_id, clock);
            entry.seen_inbox = lane == DmArrivalLane::Inbox;
            entry.seen_bus = lane == DmArrivalLane::Bus;
            let lru = entry.lru_key(key);
            inner.entries.insert(key, entry);
            inner.entry_lru.insert(lru);
        }
        let (old_lru, new_lru, first_completion) = {
            let Some(entry) = inner.entries.get_mut(&key) else {
                return;
            };
            let old_lru = entry.lru_key(key);
            entry.last_touch = clock;
            let first = if entry.completed {
                None
            } else {
                entry.completed = true;
                match lane {
                    DmArrivalLane::Inbox => {
                        entry.seen_inbox = true;
                        Some((false, entry.seen_bus, entry.sender))
                    }
                    DmArrivalLane::Bus => {
                        entry.seen_bus = true;
                        entry.completed_on_bus = true;
                        Some((true, entry.seen_inbox, entry.sender))
                    }
                }
            };
            (old_lru, entry.lru_key(key), first)
        };
        if new_lru != old_lru {
            inner.entry_lru.remove(&old_lru);
            inner.entry_lru.insert(new_lru);
        }
        let Some((on_bus, other_lane_seen, sender)) = first_completion else {
            return;
        };
        if !on_bus {
            inner.counters.completed_on_inbox = inner.counters.completed_on_inbox.saturating_add(1);
            if other_lane_seen && !inner.bus_and_inbox_counted.contains(&key) {
                inner.bus_and_inbox_counted.insert(key);
                inner.counters.bus_and_inbox = inner.counters.bus_and_inbox.saturating_add(1);
            }
        } else {
            inner.counters.completed_on_bus = inner.counters.completed_on_bus.saturating_add(1);
            if let Some(row) = inner.senders.get_mut(&sender) {
                row.bus_completed = row.bus_completed.saturating_add(1);
            }
            if other_lane_seen {
                if !inner.bus_and_inbox_counted.contains(&key) {
                    inner.bus_and_inbox_counted.insert(key);
                    inner.counters.bus_and_inbox = inner.counters.bus_and_inbox.saturating_add(1);
                }
            } else {
                inner.pending_settle.push_back((now, key));
            }
        }
    }

    /// Snapshot, settling due entries first.
    pub(crate) fn snapshot(&self) -> LegacyBusDeliverySnapshot {
        let now = Instant::now();
        let window = self.settle_window();
        let mut inner = self.lock();
        inner.settle_due(now, window);
        let unsettled = inner
            .entries
            .values()
            .filter(|e| e.pending_bus_only())
            .count();
        let mut per_peer: Vec<LegacyBusSenderRow> = inner
            .senders
            .iter()
            .map(|(sender, row)| LegacyBusSenderRow {
                sender: hex::encode(sender),
                inbox_payloads: row.inbox_payloads,
                bus_payloads: row.bus_payloads,
                max_protocol_version: row.max_protocol_version,
                bus_completed: row.bus_completed,
                bus_only_settled: row.bus_only_settled,
                no_inbox_observed: row.inbox_payloads == 0,
            })
            .collect();
        per_peer.sort_by(|a, b| {
            b.bus_payloads
                .cmp(&a.bus_payloads)
                .then_with(|| b.inbox_payloads.cmp(&a.inbox_payloads))
                .then_with(|| a.sender.cmp(&b.sender))
        });
        per_peer.truncate(LEGACY_BUS_PER_PEER_EXPORT_CAP);
        let c = &inner.counters;
        LegacyBusDeliverySnapshot {
            settle_window_ms: u64::try_from(window.as_millis()).unwrap_or(u64::MAX),
            payload_copies_inbox: c.payload_copies_inbox,
            payload_copies_bus: c.payload_copies_bus,
            completed_on_inbox: c.completed_on_inbox,
            completed_on_bus: c.completed_on_bus,
            bus_and_inbox: c.bus_and_inbox,
            bus_only_settled: c.bus_only_settled,
            bus_only_sender_inbox_observed: c.bus_only_sender_inbox_observed,
            bus_only_sender_no_inbox_observed: c.bus_only_sender_no_inbox_observed,
            bus_completed_unsettled: u64::try_from(unsettled).unwrap_or(u64::MAX),
            tracked_dms: inner.entries.len(),
            tracked_dm_capacity: LEGACY_BUS_TRACKED_DM_CAP,
            entries_evicted: c.entries_evicted,
            bus_completed_evicted_unsettled: c.bus_completed_evicted_unsettled,
            tracked_senders: inner.senders.len(),
            senders_evicted: c.senders_evicted,
            per_peer,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(sender: u8, request: u8) -> DedupeKey {
        DedupeKey {
            sender_agent_id: [sender; 32],
            request_id: [request; 16],
        }
    }

    fn tracker(window: Duration) -> LegacyBusDeliveryTracker {
        let tracker = LegacyBusDeliveryTracker::default();
        tracker.set_settle_window_for_test(window);
        tracker
    }

    const LONG: Duration = Duration::from_secs(3_600);
    const ZERO: Duration = Duration::from_millis(0);

    #[test]
    fn inbox_completion_counts_completed_on_inbox() {
        let t = tracker(LONG);
        t.observe_payload(key(1, 1), DmArrivalLane::Inbox, 2);
        t.record_completion(key(1, 1), DmArrivalLane::Inbox);
        let s = t.snapshot();
        assert_eq!(s.payload_copies_inbox, 1);
        assert_eq!(s.payload_copies_bus, 0);
        assert_eq!(s.completed_on_inbox, 1);
        assert_eq!(s.completed_on_bus, 0);
        assert_eq!(s.bus_and_inbox, 0);
        assert_eq!(s.bus_only_settled, 0);
        assert_eq!(s.tracked_dms, 1);
        assert_eq!(s.tracked_dm_capacity, LEGACY_BUS_TRACKED_DM_CAP);
        assert_eq!(s.settle_window_ms, 3_600_000);
    }

    #[test]
    fn bus_completion_with_prior_inbox_copy_is_bus_and_inbox() {
        let t = tracker(ZERO);
        t.observe_payload(key(1, 1), DmArrivalLane::Inbox, 2);
        t.observe_payload(key(1, 1), DmArrivalLane::Bus, 2);
        t.record_completion(key(1, 1), DmArrivalLane::Bus);
        let s = t.snapshot();
        assert_eq!(s.completed_on_bus, 1);
        assert_eq!(s.bus_and_inbox, 1);
        assert_eq!(s.bus_only_settled, 0);
        assert_eq!(s.bus_completed_unsettled, 0);
    }

    #[test]
    fn later_inbox_copy_moves_pending_bus_completion_to_bus_and_inbox() {
        let t = tracker(LONG);
        t.observe_payload(key(1, 1), DmArrivalLane::Bus, 1);
        t.record_completion(key(1, 1), DmArrivalLane::Bus);
        let pending = t.snapshot();
        assert_eq!(pending.bus_completed_unsettled, 1);
        assert_eq!(pending.bus_only_settled, 0);
        t.observe_payload(key(1, 1), DmArrivalLane::Inbox, 2);
        let s = t.snapshot();
        assert_eq!(s.bus_and_inbox, 1);
        assert_eq!(s.bus_completed_unsettled, 0);
        assert_eq!(s.bus_only_settled, 0);
        // A duplicate later inbox copy does not count it twice.
        t.observe_payload(key(1, 1), DmArrivalLane::Inbox, 2);
        assert_eq!(t.snapshot().bus_and_inbox, 1);
    }

    #[test]
    fn bus_only_settles_after_window_and_splits_by_sender_inbox_history() {
        let t = tracker(ZERO);
        // Sender 1 has been seen on the inbox lane before (fallback rescue
        // for some other DM is still possible, so this is the
        // "inbox observed" split).
        t.observe_payload(key(1, 9), DmArrivalLane::Inbox, 2);
        t.record_completion(key(1, 9), DmArrivalLane::Inbox);
        t.observe_payload(key(1, 1), DmArrivalLane::Bus, 2);
        t.record_completion(key(1, 1), DmArrivalLane::Bus);
        // Sender 2 was never seen on the inbox lane (legacy sender proxy).
        t.observe_payload(key(2, 1), DmArrivalLane::Bus, 1);
        t.record_completion(key(2, 1), DmArrivalLane::Bus);
        let s = t.snapshot();
        assert_eq!(s.completed_on_bus, 2);
        assert_eq!(s.bus_only_settled, 2, "{s:?}");
        assert_eq!(s.bus_only_sender_inbox_observed, 1, "{s:?}");
        assert_eq!(s.bus_only_sender_no_inbox_observed, 1, "{s:?}");
        assert_eq!(s.bus_completed_unsettled, 0);
        let row1 = s
            .per_peer
            .iter()
            .find(|row| row.sender == hex::encode([1u8; 32]));
        let row2 = s
            .per_peer
            .iter()
            .find(|row| row.sender == hex::encode([2u8; 32]));
        let (Some(row1), Some(row2)) = (row1, row2) else {
            panic!("both senders exported: {s:?}");
        };
        assert!(!row1.no_inbox_observed);
        assert_eq!(row1.bus_only_settled, 1);
        assert_eq!(row1.max_protocol_version, 2);
        assert!(row2.no_inbox_observed);
        assert_eq!(row2.bus_payloads, 1);
        assert_eq!(row2.bus_completed, 1);
        assert_eq!(row2.max_protocol_version, 1);
        // Settled counters are monotonic: reading again does not recount.
        assert_eq!(t.snapshot().bus_only_settled, 2);
    }

    #[test]
    fn only_first_completion_counts() {
        let t = tracker(LONG);
        t.observe_payload(key(1, 1), DmArrivalLane::Inbox, 2);
        t.record_completion(key(1, 1), DmArrivalLane::Inbox);
        t.observe_payload(key(1, 1), DmArrivalLane::Bus, 2);
        t.record_completion(key(1, 1), DmArrivalLane::Bus);
        let s = t.snapshot();
        assert_eq!(s.completed_on_inbox, 1);
        assert_eq!(s.completed_on_bus, 0);
    }

    #[test]
    fn inbox_completion_after_bus_copy_is_bus_and_inbox() {
        let t = tracker(LONG);
        t.observe_payload(key(1, 1), DmArrivalLane::Bus, 2);
        t.observe_payload(key(1, 1), DmArrivalLane::Inbox, 2);
        t.record_completion(key(1, 1), DmArrivalLane::Inbox);
        let s = t.snapshot();
        assert_eq!(s.completed_on_inbox, 1);
        assert_eq!(s.bus_and_inbox, 1);
    }

    #[test]
    fn dm_entry_table_is_bounded_and_prefers_keeping_pending_bus_only() {
        let t = tracker(LONG);
        // One pending bus-only DM from a legacy sender, touched first so it
        // is the stalest entry.
        t.observe_payload(key(7, 0), DmArrivalLane::Bus, 1);
        t.record_completion(key(7, 0), DmArrivalLane::Bus);
        for i in 0..LEGACY_BUS_TRACKED_DM_CAP {
            let k = DedupeKey {
                sender_agent_id: [3; 32],
                request_id: (i as u128).to_be_bytes(),
            };
            t.observe_payload(k, DmArrivalLane::Inbox, 2);
        }
        let s = t.snapshot();
        assert!(s.tracked_dms <= LEGACY_BUS_TRACKED_DM_CAP, "{s:?}");
        assert!(s.entries_evicted >= 1, "{s:?}");
        // Pending bus-only entries are evicted last, so this one survives
        // and stays pending until its settle window elapses.
        assert_eq!(s.bus_completed_evicted_unsettled, 0, "{s:?}");
        assert_eq!(s.bus_completed_unsettled, 1, "{s:?}");
    }

    #[test]
    fn post_settle_inbox_copy_does_not_double_count_bus_and_inbox() {
        let t = tracker(ZERO);
        t.observe_payload(key(1, 1), DmArrivalLane::Bus, 1);
        t.record_completion(key(1, 1), DmArrivalLane::Bus);
        let settled = t.snapshot();
        assert_eq!(settled.bus_only_settled, 1, "{settled:?}");
        assert_eq!(settled.bus_and_inbox, 0, "{settled:?}");

        t.observe_payload(key(1, 1), DmArrivalLane::Inbox, 2);
        let after = t.snapshot();
        assert_eq!(after.bus_only_settled, 1, "{after:?}");
        assert_eq!(after.bus_and_inbox, 0, "{after:?}");
        assert_eq!(after.payload_copies_inbox, 1, "{after:?}");
        assert_eq!(after.bus_completed_unsettled, 0, "{after:?}");

        // Without an intermediate snapshot, observe_payload settles due
        // entries before applying the late inbox copy.
        t.observe_payload(key(2, 1), DmArrivalLane::Bus, 1);
        t.record_completion(key(2, 1), DmArrivalLane::Bus);
        t.observe_payload(key(2, 1), DmArrivalLane::Inbox, 2);
        let direct = t.snapshot();
        assert_eq!(direct.bus_only_settled, 2, "{direct:?}");
        assert_eq!(direct.bus_and_inbox, 0, "{direct:?}");
    }

    #[test]
    fn sender_table_lru_evicts_stalest_sender_at_cap() {
        let t = tracker(LONG);
        let sender_id = |i: usize| -> [u8; 32] {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&(i as u64).to_be_bytes());
            id
        };
        for i in 0..LEGACY_BUS_TRACKED_SENDER_CAP {
            let k = DedupeKey {
                sender_agent_id: sender_id(i),
                request_id: [1; 16],
            };
            t.observe_payload(k, DmArrivalLane::Bus, 1);
        }
        // Refresh sender 0 so sender 1 becomes the least recently used.
        t.observe_payload(
            DedupeKey {
                sender_agent_id: sender_id(0),
                request_id: [2; 16],
            },
            DmArrivalLane::Bus,
            1,
        );
        t.observe_payload(
            DedupeKey {
                sender_agent_id: sender_id(LEGACY_BUS_TRACKED_SENDER_CAP),
                request_id: [1; 16],
            },
            DmArrivalLane::Bus,
            1,
        );
        let s = t.snapshot();
        assert_eq!(s.senders_evicted, 1, "{s:?}");
        assert_eq!(s.tracked_senders, LEGACY_BUS_TRACKED_SENDER_CAP, "{s:?}");
        let inner = t.lock();
        assert!(inner.senders.contains_key(&sender_id(0)));
        assert!(!inner.senders.contains_key(&sender_id(1)));
        assert!(inner
            .senders
            .contains_key(&sender_id(LEGACY_BUS_TRACKED_SENDER_CAP)));
        assert_eq!(inner.sender_lru.len(), inner.senders.len());
    }

    #[test]
    fn entry_table_lru_evicts_stalest_pending_when_all_pending() {
        let t = tracker(LONG);
        let dm_key = |i: usize| DedupeKey {
            sender_agent_id: [5; 32],
            request_id: (i as u128).to_be_bytes(),
        };
        for i in 0..LEGACY_BUS_TRACKED_DM_CAP {
            let k = dm_key(i);
            t.observe_payload(k, DmArrivalLane::Bus, 1);
            t.record_completion(k, DmArrivalLane::Bus);
        }
        // Touch entry 0 so entry 1 is the stalest pending entry.
        t.observe_payload(dm_key(0), DmArrivalLane::Bus, 1);
        let overflow = dm_key(LEGACY_BUS_TRACKED_DM_CAP);
        t.observe_payload(overflow, DmArrivalLane::Inbox, 2);

        let s = t.snapshot();
        assert_eq!(s.entries_evicted, 1, "{s:?}");
        assert_eq!(s.bus_completed_evicted_unsettled, 1, "{s:?}");
        assert_eq!(s.bus_only_settled, 1, "{s:?}");
        assert_eq!(s.tracked_dms, LEGACY_BUS_TRACKED_DM_CAP, "{s:?}");
        let inner = t.lock();
        assert!(inner.entries.contains_key(&dm_key(0)));
        assert!(!inner.entries.contains_key(&dm_key(1)));
        assert_eq!(inner.entry_lru.len(), inner.entries.len());
    }

    #[test]
    fn poisoned_mutex_is_recovered() {
        let t = tracker(LONG);
        t.observe_payload(key(1, 1), DmArrivalLane::Inbox, 2);
        t.poison_for_test();
        t.record_completion(key(1, 1), DmArrivalLane::Inbox);
        let s = t.snapshot();
        assert_eq!(s.completed_on_inbox, 1);
        assert_eq!(s.payload_copies_inbox, 1);
    }

    #[test]
    fn snapshot_serializes_with_documented_field_names() {
        let t = tracker(LONG);
        let v = serde_json::to_value(t.snapshot()).unwrap_or(serde_json::Value::Null);
        for field in [
            "settle_window_ms",
            "payload_copies_inbox",
            "payload_copies_bus",
            "completed_on_inbox",
            "completed_on_bus",
            "bus_and_inbox",
            "bus_only_settled",
            "bus_only_sender_inbox_observed",
            "bus_only_sender_no_inbox_observed",
            "bus_completed_unsettled",
            "tracked_dms",
            "tracked_dm_capacity",
            "entries_evicted",
            "bus_completed_evicted_unsettled",
            "tracked_senders",
            "senders_evicted",
            "per_peer",
        ] {
            assert!(v.get(field).is_some(), "missing {field}: {v}");
        }
        assert_eq!(v["settle_window_ms"], 3_600_000);
    }
}
