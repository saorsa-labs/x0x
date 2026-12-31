//! Token bucket of the Leaf upload cap (`[C]` `src/network/upload_cap.rs`).
//!
//! Every sent byte spends tokens. Forwarded gossip never waits: below a quarter of the
//! burst a Leaf stops pushing it and only announces it (`LazyForward`), until half of the
//! burst is back. Presence beacons wait for tokens. Fulls have no cap.

use crate::frames::{MS, SEC, TOPICS};

const MIN_BURST: f64 = 65_536.0;
const ENTER: f64 = 0.25;
const EXIT: f64 = 0.50;
/// Debt limit in bursts.
const MAX_DEBT: f64 = 2.0;
/// Longest pause before an own publish.
const PACE_MAX: u64 = 250 * MS;

#[derive(Clone, Default)]
pub struct UploadCap {
    /// Bytes per microsecond; 0 means no cap.
    rate: f64,
    burst: f64,
    tokens: f64,
    /// Beacon bytes that wait for tokens.
    held: f64,
    last: u64,
    degraded: bool,
    /// Bytes per microsecond of unsimulated floods per topic, and when each rate ends.
    drains: Vec<(f64, u64)>,
}

impl UploadCap {
    pub fn new(bytes_per_s: f64) -> Self {
        let burst = bytes_per_s.max(MIN_BURST);
        Self {
            rate: bytes_per_s / SEC as f64,
            burst,
            tokens: burst,
            ..Self::default()
        }
    }

    pub fn reset(&mut self, now: u64) {
        *self = Self {
            last: now,
            ..Self::new(self.rate * SEC as f64)
        };
    }

    fn advance(&mut self, now: u64) {
        let from = self.last;
        if now > from {
            let drained: f64 = self
                .drains
                .iter()
                .map(|d| d.0 * d.1.min(now).saturating_sub(from) as f64)
                .sum();
            self.tokens += self.rate * (now - from) as f64 - drained;
            self.last = now;
        }
        if self.held > 0.0 {
            // The beacons kept the bucket empty until now or until they were all sent.
            self.degraded = true;
            let sent = self.tokens.clamp(0.0, self.held);
            self.held -= sent;
            self.tokens -= sent;
        }
        self.tokens = self.tokens.clamp(-MAX_DEBT * self.burst, self.burst);
        if self.tokens < ENTER * self.burst {
            self.degraded = true;
        } else if self.tokens >= EXIT * self.burst {
            self.degraded = false;
        }
    }

    pub fn spend(&mut self, now: u64, bytes: f64) {
        if self.rate > 0.0 {
            self.advance(now);
            self.tokens -= bytes;
            self.advance(now);
        }
    }

    /// Spends the bytes of `w - 1` unsimulated copies over the next `gap`.
    pub fn represent(&mut self, now: u64, topic: usize, bytes: f64, w: f64, gap: u64) {
        if self.rate <= 0.0 {
            return;
        }
        self.advance(now);
        self.drains.resize(TOPICS, (0.0, 0));
        let d = &mut self.drains[topic];
        let left = d.0 * d.1.saturating_sub(now) as f64;
        let gap = gap.max(1);
        *d = ((left + bytes * (w - 1.0)) / gap as f64, now + gap);
    }

    /// Queues presence beacons behind the bucket.
    pub fn hold(&mut self, now: u64, bytes: f64) {
        if self.rate > 0.0 {
            self.advance(now);
            self.held += bytes;
            self.advance(now);
        }
    }

    /// Whether forwarded gossip is announced instead of pushed.
    pub fn degraded(&mut self, now: u64) -> bool {
        if self.rate <= 0.0 {
            return false;
        }
        self.advance(now);
        self.degraded
    }

    /// Pause before an own publish of `bytes`.
    pub fn pace(&mut self, now: u64, bytes: f64) -> u64 {
        if self.rate <= 0.0 {
            return 0;
        }
        self.advance(now);
        let short = bytes.min(self.burst) - self.tokens;
        ((short / self.rate).max(0.0) as u64).min(PACE_MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RATE: f64 = 125_000.0;

    #[test]
    fn gossip_degrades_below_a_quarter_and_recovers_at_half() {
        let mut cap = UploadCap::new(RATE);
        cap.spend(0, 0.70 * RATE);
        assert!(!cap.degraded(0));
        cap.spend(0, 0.10 * RATE);
        assert!(cap.degraded(0));
        assert!(cap.degraded(200 * MS));
        assert!(!cap.degraded(310 * MS));
    }

    #[test]
    fn small_caps_keep_the_64_kib_burst() {
        let mut cap = UploadCap::new(1_000.0);
        cap.spend(0, 40_000.0);
        assert!(!cap.degraded(0));
        cap.spend(0, 10_000.0);
        assert!(cap.degraded(0));
    }

    #[test]
    fn a_round_of_beacons_holds_the_bucket_empty() {
        let mut cap = UploadCap::new(RATE);
        // 44 beacons: 237 KB against a 125 KB burst.
        cap.hold(0, 44.0 * 5_392.0);
        assert!(cap.degraded(0));
        assert!(cap.degraded(SEC));
        assert!(!cap.degraded(2 * SEC));
    }

    #[test]
    fn debt_is_bounded() {
        let mut cap = UploadCap::new(RATE);
        cap.spend(0, 100.0 * RATE);
        assert!(cap.degraded(2 * SEC));
        assert!(!cap.degraded(2_600 * MS));
    }

    #[test]
    fn represented_bytes_drain_at_their_rate() {
        let mut cap = UploadCap::new(RATE);
        cap.represent(0, 0, 10_000.0, 201.0, 10 * SEC);
        assert!(!cap.degraded(SEC));
        // 200 KB/s against 125 KB/s empties the bucket.
        assert!(cap.degraded(3 * SEC));
        assert!(!cap.degraded(20 * SEC));
    }

    #[test]
    fn a_full_is_never_degraded() {
        let mut cap = UploadCap::new(0.0);
        cap.spend(0, 1e12);
        cap.hold(0, 1e12);
        assert!(!cap.degraded(0));
        assert_eq!(cap.pace(0, 1e9), 0);
    }
}
