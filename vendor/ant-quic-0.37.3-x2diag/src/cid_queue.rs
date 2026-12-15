// Copyright 2024 Saorsa Labs Ltd.
//
// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Licensed under either of the MIT license (LICENSE-MIT) or the Apache
// License, Version 2.0 (LICENSE-APACHE), at your option.

use std::collections::{BTreeMap, BTreeSet};

use crate::{ConnectionId, ResetToken, frame::NewConnectionId};

/// DataType stored in CidQueue buffer
type CidData = (ConnectionId, Option<ResetToken>);

/// Active remote Connection ID window with RFC 9000 §5.1.1 out-of-order retirement
/// support for ADR-021 speculative path probing.
#[derive(Debug)]
pub(crate) struct CidQueue {
    /// Currently active remote CID `(sequence, cid, reset_token)`.
    active: (u64, ConnectionId, Option<ResetToken>),
    /// Unleased, unretired spare CIDs keyed by sequence number.
    spares: BTreeMap<u64, CidData>,
    /// CIDs currently leased to speculative `probing_paths` (still active on the wire).
    leased: BTreeMap<u64, CidData>,
    /// Lowest sequence number not yet retired in-order (all `seq < retire_floor` are retired).
    retire_floor: u64,
    /// Sequences `>= retire_floor` retired out-of-order (e.g. losing speculative probes).
    retired_above_floor: BTreeSet<u64>,
}

impl CidQueue {
    pub(crate) fn new(cid: ConnectionId) -> Self {
        Self {
            active: (0, cid, None),
            spares: BTreeMap::new(),
            leased: BTreeMap::new(),
            retire_floor: 0,
            retired_above_floor: BTreeSet::new(),
        }
    }

    fn min_live_seq(&self) -> u64 {
        let mut min_seq = self.active.0;
        if let Some(&s) = self.spares.keys().next() {
            min_seq = min_seq.min(s);
        }
        if let Some(&s) = self.leased.keys().next() {
            min_seq = min_seq.min(s);
        }
        min_seq
    }

    fn advance_retire_floor(&mut self) {
        let floor = self.min_live_seq();
        if floor > self.retire_floor {
            self.retire_floor = floor;
            self.retired_above_floor.retain(|&s| s >= floor);
        }
        while self.retired_above_floor.remove(&self.retire_floor) {
            self.retire_floor = self.retire_floor.saturating_add(1);
        }
    }

    /// Number of out-of-order retired sequences held above `retire_floor`.
    pub(crate) fn out_of_order_retired_count(&self) -> usize {
        self.retired_above_floor.len()
    }

    /// Handle a `NEW_CONNECTION_ID` frame
    ///
    /// Returns the exact sequence numbers retired (never including live leased probe
    /// CIDs `>= retire_prior_to` and always including the retired active CID) plus
    /// the reset token of the new active CID iff the active CID was retired.
    pub(crate) fn insert(
        &mut self,
        cid: NewConnectionId,
    ) -> Result<Option<(Vec<u64>, ResetToken)>, InsertError> {
        if cid.sequence < self.retire_floor || self.retired_above_floor.contains(&cid.sequence) {
            return Err(InsertError::Retired);
        }

        let effective_floor = self.retire_floor.max(cid.retire_prior_to);
        let already_known = cid.sequence == self.active.0
            || self.spares.contains_key(&cid.sequence)
            || self.leased.contains_key(&cid.sequence);

        if !already_known {
            // RFC 9000 §5.1.1: count unretired sequence slots in `[effective_floor..=cid.sequence]`
            // excluding CIDs already retired out-of-order above `effective_floor`.
            let retired_in_span = self
                .retired_above_floor
                .range(effective_floor..cid.sequence)
                .count() as u64;
            let unretired_span = cid
                .sequence
                .saturating_sub(effective_floor)
                .saturating_add(1)
                .saturating_sub(retired_in_span);
            let live_after_retire = usize::from(self.active.0 >= effective_floor)
                + self.spares.range(effective_floor..).count()
                + self.leased.range(effective_floor..).count()
                + 1;
            if unretired_span > Self::LEN as u64 || live_after_retire > Self::LEN {
                return Err(InsertError::ExceedsLimit);
            }
        }

        let orig_floor = self.retire_floor;
        let old_active_seq = self.active.0;
        let active_retired = cid.retire_prior_to > old_active_seq;
        let mut to_retire = Vec::new();

        if cid.retire_prior_to > self.retire_floor {
            let cap_end = cid
                .retire_prior_to
                .min(orig_floor.saturating_add(Self::LEN as u64));
            for seq in orig_floor..cap_end {
                if !self.retired_above_floor.contains(&seq) {
                    to_retire.push(seq);
                }
            }
            if active_retired && old_active_seq >= cap_end {
                to_retire.push(old_active_seq);
            }
            for &seq in self.spares.keys() {
                if seq >= cap_end && seq < cid.retire_prior_to {
                    to_retire.push(seq);
                }
            }
            for &seq in self.leased.keys() {
                if seq >= cap_end && seq < cid.retire_prior_to {
                    to_retire.push(seq);
                }
            }
            self.spares.retain(|&s, _| s >= cid.retire_prior_to);
            self.leased.retain(|&s, _| s >= cid.retire_prior_to);
            self.retired_above_floor
                .retain(|&s| s >= cid.retire_prior_to);
            self.retire_floor = cid.retire_prior_to;
        }

        if cid.sequence == self.active.0 && !active_retired {
            self.active = (cid.sequence, cid.id, Some(cid.reset_token));
        } else if !self.leased.contains_key(&cid.sequence) {
            self.spares
                .insert(cid.sequence, (cid.id, Some(cid.reset_token)));
        }

        if !active_retired {
            return Ok(None);
        }

        let Some((&next_seq, _)) = self.spares.iter().next() else {
            return Ok(None);
        };
        let Some((next_cid, next_token)) = self.spares.remove(&next_seq) else {
            return Ok(None);
        };
        let skip_cap = next_seq.min(orig_floor.saturating_add(Self::LEN as u64));
        for seq in cid.retire_prior_to..skip_cap {
            if !self.leased.contains_key(&seq) && !self.retired_above_floor.contains(&seq) {
                to_retire.push(seq);
                self.retired_above_floor.insert(seq);
            }
        }
        self.active = (next_seq, next_cid, next_token);
        self.advance_retire_floor();

        let Some(token) = next_token else {
            return Ok(None);
        };
        to_retire.sort_unstable();
        to_retire.dedup();
        Ok(Some((to_retire, token)))
    }

    /// Switch to next active CID if possible, return
    /// 1) the corresponding ResetToken and 2) a non-empty range preceding it to retire
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn next(&mut self) -> Option<(ResetToken, std::ops::Range<u64>)> {
        let (&next_seq, _) = self.spares.iter().next()?;
        let (next_cid, next_token) = self.spares.remove(&next_seq)?;
        let token = next_token?;

        let orig_seq = self.active.0;
        self.active = (next_seq, next_cid, Some(token));
        self.advance_retire_floor();
        Some((token, orig_seq..next_seq))
    }

    /// Switch to the next active CID while skipping any sequence numbers already retired
    /// out-of-order or currently leased to an active probe path.
    pub(crate) fn next_unretired(&mut self) -> Option<(ResetToken, Vec<u64>)> {
        let (&next_seq, _) = self.spares.iter().next()?;
        let (next_cid, next_token) = self.spares.remove(&next_seq)?;
        let token = next_token?;

        let orig_seq = self.active.0;
        let mut to_retire = Vec::new();
        for seq in orig_seq..next_seq {
            if !self.retired_above_floor.contains(&seq) && !self.leased.contains_key(&seq) {
                to_retire.push(seq);
                if seq >= self.retire_floor {
                    self.retired_above_floor.insert(seq);
                }
            }
        }
        self.active = (next_seq, next_cid, Some(token));
        self.advance_retire_floor();
        Some((token, to_retire))
    }

    /// Lease one distinct unused (spare) remote CID for a speculative direct path probe
    /// without disturbing the active CID (ADR-021 §3/§4).
    pub(crate) fn lease_spare(&mut self) -> Option<(u64, ConnectionId, Option<ResetToken>)> {
        let (&seq, _) = self.spares.iter().next()?;
        let (cid, token) = self.spares.remove(&seq)?;
        self.leased.insert(seq, (cid, token));
        Some((seq, cid, token))
    }

    /// Whether a leased probe CID sequence is still live (not evicted by peer `retire_prior_to`).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn is_leased_valid(&self, seq: u64) -> bool {
        self.leased.contains_key(&seq)
    }

    /// Mark a leased probe CID as retired (e.g. when its probe lost or expired).
    /// Returns `true` when the caller should queue `RETIRE_CONNECTION_ID(seq)`.
    pub(crate) fn mark_leased_retired(&mut self, seq: u64) -> bool {
        if self.leased.remove(&seq).is_none() {
            return false;
        }
        if seq >= self.retire_floor {
            self.retired_above_floor.insert(seq);
        }
        self.advance_retire_floor();
        true
    }

    /// Promote a validated leased probe CID to the active CID while returning the previous active
    /// CID (unretired, so the caller can hold it on `prev_path` for drain/rollback).
    /// Callers must cancel/retire losing probes before calling `activate_leased`.
    pub(crate) fn activate_leased(
        &mut self,
        seq: u64,
        cid: ConnectionId,
        reset_token: Option<ResetToken>,
    ) -> Option<(u64, ConnectionId, Option<ResetToken>)> {
        self.leased.remove(&seq)?;
        let (old_seq, old_cid, old_token) = self.active;
        // Keep `old_seq` tracked as leased while held on `prev_path` so the active-CID
        // accounting reflects it until `retire_previous_active` or `restore_previous_active`.
        self.leased.insert(old_seq, (old_cid, old_token));
        self.active = (seq, cid, reset_token);
        Some((old_seq, old_cid, old_token))
    }

    /// Retire the previously active CID held on `prev_path` once the drain grace completes.
    pub(crate) fn retire_previous_active(&mut self, prev_seq: u64) -> bool {
        if self.leased.remove(&prev_seq).is_some() {
            if prev_seq >= self.retire_floor {
                self.retired_above_floor.insert(prev_seq);
            }
            self.advance_retire_floor();
            return true;
        }
        false
    }

    /// Restore a previously active CID on blackhole rollback before the promoted path received its
    /// first 1-RTT ACK. Returns `Some(abandoned_seq)` so the caller queues `RETIRE_CONNECTION_ID`
    /// for the failed promoted CID.
    pub(crate) fn restore_previous_active(
        &mut self,
        prev_seq: u64,
        prev_cid: ConnectionId,
        prev_token: Option<ResetToken>,
    ) -> Option<u64> {
        self.leased.remove(&prev_seq)?;
        let (abandoned_seq, _, _) = self.active;
        self.active = (prev_seq, prev_cid, prev_token);
        if abandoned_seq >= self.retire_floor {
            self.retired_above_floor.insert(abandoned_seq);
        }
        self.advance_retire_floor();
        Some(abandoned_seq)
    }

    /// Replace the initial CID
    pub(crate) fn update_initial_cid(&mut self, cid: ConnectionId) {
        debug_assert_eq!(self.active.0, 0);
        self.active = (0, cid, None);
    }

    /// Return active remote CID itself
    pub(crate) fn active(&self) -> ConnectionId {
        self.active.1
    }

    /// Return the sequence number of active remote CID
    pub(crate) fn active_seq(&self) -> u64 {
        self.active.0
    }

    /// Return the number of unused (spare) remote CIDs currently queued beyond the active CID.
    ///
    /// Used by ADR-015 / ADR-021 speculative candidate probing to bound concurrent probe paths
    /// (`min(MAX_CONCURRENT_PROBE_PATHS, rem_cids.spare_count())`) without reusing an active DCID.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn spare_count(&self) -> usize {
        self.spares.len()
    }

    /// Active Connection ID pool capacity (ADR-021: 1 active + 8 concurrent ADR-015 spray probes
    /// + 2 standby/migration slots + 5 retirement headroom).
    pub(crate) const LEN: usize = 16;
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum InsertError {
    /// CID was already retired
    Retired,
    /// Sequence number violates the leading edge of the window
    ExceedsLimit,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cid(sequence: u64, retire_prior_to: u64) -> NewConnectionId {
        NewConnectionId {
            sequence,
            id: ConnectionId::new(&[0xAB; 8]),
            reset_token: ResetToken::from([0xCD; crate::RESET_TOKEN_SIZE]),
            retire_prior_to,
        }
    }

    fn initial_cid() -> ConnectionId {
        ConnectionId::new(&[0xFF; 8])
    }

    #[test]
    fn next_dense() {
        let mut q = CidQueue::new(initial_cid());
        assert!(q.next().is_none());
        assert!(q.next().is_none());

        for i in 1..CidQueue::LEN as u64 {
            q.insert(cid(i, 0)).unwrap();
        }
        for i in 1..CidQueue::LEN as u64 {
            let (_, retire) = q.next().unwrap();
            assert_eq!(q.active_seq(), i);
            assert_eq!(retire.end - retire.start, 1);
        }
        assert!(q.next().is_none());
    }
    #[test]
    fn next_sparse() {
        let mut q = CidQueue::new(initial_cid());
        let seqs = (1..CidQueue::LEN as u64).filter(|x| x % 2 == 0);
        for i in seqs.clone() {
            q.insert(cid(i, 0)).unwrap();
        }
        for i in seqs {
            let (_, retire) = q.next().unwrap();
            assert_eq!(q.active_seq(), i);
            assert_eq!(retire, (q.active_seq().saturating_sub(2))..q.active_seq());
        }
        assert!(q.next().is_none());
    }

    #[test]
    fn wrap() {
        let mut q = CidQueue::new(initial_cid());

        for i in 1..CidQueue::LEN as u64 {
            q.insert(cid(i, 0)).unwrap();
        }
        for _ in 1..(CidQueue::LEN as u64 - 1) {
            q.next().unwrap();
        }
        for i in CidQueue::LEN as u64..(CidQueue::LEN as u64 + 3) {
            q.insert(cid(i, 0)).unwrap();
        }
        for i in (CidQueue::LEN as u64 - 1)..(CidQueue::LEN as u64 + 3) {
            q.next().unwrap();
            assert_eq!(q.active_seq(), i);
        }
        assert!(q.next().is_none());
    }

    #[test]
    fn retire_dense() {
        let mut q = CidQueue::new(initial_cid());

        for i in 1..CidQueue::LEN as u64 {
            q.insert(cid(i, 0)).unwrap();
        }
        assert_eq!(q.active_seq(), 0);

        assert_eq!(q.insert(cid(4, 2)).unwrap().unwrap().0, vec![0, 1]);
        assert_eq!(q.active_seq(), 2);
        assert_eq!(q.insert(cid(4, 2)), Ok(None));

        for i in 2..(CidQueue::LEN as u64 - 1) {
            let _ = q.next().unwrap();
            assert_eq!(q.active_seq(), i + 1);
            assert_eq!(q.insert(cid(i + 1, i + 1)), Ok(None));
        }

        assert!(q.next().is_none());
    }

    #[test]
    fn retire_sparse() {
        // Retiring CID 0 when CID 1 is not known should retire CID 1 as we move to CID 2
        let mut q = CidQueue::new(initial_cid());
        q.insert(cid(2, 0)).unwrap();
        assert_eq!(q.insert(cid(3, 1)).unwrap().unwrap().0, vec![0, 1]);
        assert_eq!(q.active_seq(), 2);
    }

    #[test]
    fn retire_many() {
        let mut q = CidQueue::new(initial_cid());
        q.insert(cid(2, 0)).unwrap();
        assert_eq!(
            q.insert(cid(1_000_000, 1_000_000)).unwrap().unwrap().0,
            (0..CidQueue::LEN as u64).collect::<Vec<_>>(),
        );
        assert_eq!(q.active_seq(), 1_000_000);
    }

    #[test]
    fn insert_limit() {
        let mut q = CidQueue::new(initial_cid());
        assert_eq!(q.insert(cid(CidQueue::LEN as u64 - 1, 0)), Ok(None));
        assert_eq!(
            q.insert(cid(CidQueue::LEN as u64, 0)),
            Err(InsertError::ExceedsLimit)
        );
    }

    #[test]
    fn insert_duplicate() {
        let mut q = CidQueue::new(initial_cid());
        q.insert(cid(0, 0)).unwrap();
        q.insert(cid(0, 0)).unwrap();
    }

    #[test]
    fn insert_retired() {
        let mut q = CidQueue::new(initial_cid());
        assert_eq!(
            q.insert(cid(0, 0)),
            Ok(None),
            "reinserting active CID succeeds"
        );
        assert!(q.next().is_none(), "active CID isn't requeued");
        q.insert(cid(1, 0)).unwrap();
        q.next().unwrap();
        assert_eq!(
            q.insert(cid(0, 0)),
            Err(InsertError::Retired),
            "previous active CID is already retired"
        );
    }

    #[test]
    fn retire_then_insert_next() {
        let mut q = CidQueue::new(initial_cid());
        for i in 1..CidQueue::LEN as u64 {
            q.insert(cid(i, 0)).unwrap();
        }
        q.next().unwrap();
        q.insert(cid(CidQueue::LEN as u64, 0)).unwrap();
        assert_eq!(
            q.insert(cid(CidQueue::LEN as u64 + 1, 0)),
            Err(InsertError::ExceedsLimit)
        );
    }

    #[test]
    fn always_valid() {
        let mut q = CidQueue::new(initial_cid());
        assert!(q.next().is_none());
        assert_eq!(q.active(), initial_cid());
        assert_eq!(q.active_seq(), 0);
    }

    #[test]
    fn cid_queue_len_16_and_spare_count() {
        assert_eq!(CidQueue::LEN, 16);
        assert_eq!(crate::LOC_CID_COUNT, 16);

        let mut q = CidQueue::new(initial_cid());
        assert_eq!(q.spare_count(), 0);

        // Simulated <= 0.30.x peer issues LOC_CID_COUNT = 8 total CIDs (seq 0..8 -> 7 spare).
        for seq in 1..8u64 {
            q.insert(cid(seq, 0)).unwrap();
        }
        assert_eq!(q.spare_count(), 7);
        // Outbound probe budget dynamically caps to min(MAX_CONCURRENT_PROBE_PATHS=8, spare_count).
        assert_eq!(8usize.min(q.spare_count()), 7);

        // Wave-4 peer issues 16 total CIDs (seq 0..16 -> 15 spare, unblocking N = 8 spray + headroom).
        for seq in 8..CidQueue::LEN as u64 {
            q.insert(cid(seq, 0)).unwrap();
        }
        assert_eq!(q.spare_count(), 15);
        assert_eq!(8usize.min(q.spare_count()), 8);
        assert_eq!(
            q.insert(cid(CidQueue::LEN as u64, 0)),
            Err(InsertError::ExceedsLimit)
        );

        // Consuming one CID lowers spare_count and opens one slot for replenishment.
        q.next().unwrap();
        assert_eq!(q.spare_count(), 14);
        q.insert(cid(CidQueue::LEN as u64, 0)).unwrap();
        assert_eq!(q.spare_count(), 15);
    }

    #[test]
    fn probe_cid_lease_retire_activate_and_rollback() {
        let mut q = CidQueue::new(initial_cid());
        for seq in 1..CidQueue::LEN as u64 {
            let mut bytes = [0u8; 8];
            bytes[0] = seq as u8;
            q.insert(NewConnectionId {
                sequence: seq,
                id: ConnectionId::new(&bytes),
                reset_token: ResetToken::from([seq as u8; crate::RESET_TOKEN_SIZE]),
                retire_prior_to: 0,
            })
            .unwrap();
        }
        assert_eq!(q.spare_count(), 15);

        // Lease 8 distinct spare CIDs without disturbing active seq 0.
        let mut leased = Vec::new();
        for _ in 0..8 {
            leased.push(q.lease_spare().expect("spare CID available"));
        }
        assert_eq!(q.active(), initial_cid());
        assert_eq!(q.active_seq(), 0);
        assert_eq!(q.spare_count(), 7);
        let unique_cids: std::collections::HashSet<_> = leased.iter().map(|(_, c, _)| *c).collect();
        assert_eq!(unique_cids.len(), 8);

        // Retire losing probes 1..=4 and 6..=8 before activating winner #5.
        let (win_seq, win_cid, win_token) = leased[4];
        assert_eq!(win_seq, 5);
        for (idx, &(seq, _, _)) in leased.iter().enumerate() {
            if idx != 4 {
                assert!(q.mark_leased_retired(seq));
                assert!(!q.mark_leased_retired(seq));
            }
        }

        let (old_seq, old_cid, old_token) = q
            .activate_leased(win_seq, win_cid, win_token)
            .expect("activate leased winner");
        assert_eq!(old_seq, 0);
        assert_eq!(old_cid, initial_cid());
        assert_eq!(old_token, None);
        assert_eq!(q.active_seq(), 5);
        assert_eq!(q.active(), win_cid);

        // Rollback restores seq 0 as active and returns seq 5 for retirement.
        let abandoned = q
            .restore_previous_active(old_seq, old_cid, old_token)
            .expect("rollback restores previous active CID");
        assert_eq!(abandoned, 5);
        assert_eq!(q.active_seq(), 0);
        assert_eq!(q.active(), initial_cid());

        // Subsequent next_unretired skips retired slots 1..=8 and only retires seq 0.
        let (_, retired_next) = q.next_unretired().expect("next unretired spare at seq 9");
        assert_eq!(q.active_seq(), 9);
        assert_eq!(retired_next, vec![0]);
    }

    #[test]
    fn insert_retire_prior_to_preserves_live_leases_and_retires_old_active() {
        let mut q = CidQueue::new(initial_cid());
        for seq in 1..=3u64 {
            q.insert(cid(seq, 0)).unwrap();
        }
        // Lease seq 1 and seq 2 to probes; leave seq 3 as spare.
        assert_eq!(q.lease_spare().unwrap().0, 1);
        assert_eq!(q.lease_spare().unwrap().0, 2);

        // Peer sends seq 4 with retire_prior_to = 1 (retires seq 0, leaves leased 1 & 2 live).
        let (retired, _) = q.insert(cid(4, 1)).unwrap().expect("active seq 0 retired");
        assert_eq!(
            retired,
            vec![0],
            "live leased CIDs 1 and 2 must not be retired"
        );
        assert_eq!(q.active_seq(), 3);
        assert!(q.is_leased_valid(1));
        assert!(q.is_leased_valid(2));
        // Retiring lease 1 later works once and does not double-retire.
        assert!(q.mark_leased_retired(1));
        assert!(!q.mark_leased_retired(1));
    }
}
