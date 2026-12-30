//! FIFO work queue of one node resource (uplink or verify workers).
//!
//! A sampled flood stands for `w` floods, but only one of them is simulated. The work
//! of the other `w - 1` is spread evenly over the time until the topic's next sample,
//! so the queue sees the real offered rate instead of one burst or nothing.

use crate::rng::Rng;

#[derive(Clone, Copy, Default)]
struct Share {
    /// Work per unit of time, both in microseconds.
    rate: f64,
    until: u64,
    /// Frames queued at one instant form a burst: its size so far, and the sums over all
    /// frames of their size and of the burst sizes squared. Floods of a topic overlap, so
    /// the sums run over every flood seen.
    burst: f64,
    at: u64,
    total: f64,
    square: f64,
}

#[derive(Clone, Default)]
pub struct Queue {
    /// Accepted work that is not finished at `last`.
    backlog: f64,
    /// Wait of the current busy period behind unsimulated bursts. It is not work: it
    /// runs out in real time, whatever the load.
    lag: f64,
    last: u64,
    offered: f64,
    peak: f64,
    /// Indexed by topic; empty while nothing is sampled.
    shares: Vec<Share>,
}

/// The waiting-time formula diverges at full load. Above this the backlog itself grows.
const MAX_LOAD: f64 = 0.98;

impl Queue {
    pub fn reset(&mut self, now: u64) {
        *self = Self {
            last: now,
            ..Self::default()
        };
    }

    fn advance(&mut self, now: u64) {
        if now <= self.last {
            return;
        }
        let arrived: f64 = self
            .shares
            .iter()
            .map(|s| s.rate * s.until.min(now).saturating_sub(self.last) as f64)
            .sum();
        let elapsed = (now - self.last) as f64;
        self.offered += arrived;
        self.backlog = (self.backlog + arrived - elapsed).max(0.0);
        self.lag = (self.lag - elapsed).max(0.0);
        self.peak = self.peak.max(self.backlog);
        self.last = now;
    }

    /// Adds the `w - 1` unsimulated copies of `work` over the next `gap`.
    pub fn represent(&mut self, now: u64, topic: usize, work: f64, w: f64, gap: u64) {
        self.advance(now);
        if self.shares.len() <= topic {
            self.shares.resize(topic + 1, Share::default());
        }
        let s = &mut self.shares[topic];
        let left = s.rate * s.until.saturating_sub(now) as f64;
        let gap = gap.max(1);
        s.rate = (left + work * (w - 1.0)) / gap as f64;
        s.until = now + gap;
        if s.at != now {
            s.burst = 0.0;
        }
        s.square += work * (work + 2.0 * s.burst);
        s.total += work;
        s.burst += work;
        s.at = now;
    }

    /// Queues `work` and returns its finish time.
    pub fn push(&mut self, now: u64, work: f64, rng: &mut Rng) -> u64 {
        self.advance(now);
        if self.backlog <= 0.0 && self.lag <= 0.0 {
            self.lag = self.wait(now, rng);
        }
        self.backlog += work;
        self.offered += work;
        self.peak = self.peak.max(self.backlog);
        now + (self.lag + self.backlog) as u64
    }

    /// Counts steady work toward the offered load without queueing it.
    pub fn note(&mut self, work: f64) {
        self.offered += work;
    }

    /// Wait behind unsimulated bursts while the queue is not overloaded: the
    /// Pollaczek-Khinchine mean, with an exponential tail.
    fn wait(&self, now: u64, rng: &mut Rng) -> f64 {
        let live = self
            .shares
            .iter()
            .filter(|s| s.until > now && s.total > 0.0);
        let (load, square) = live.fold((0.0, 0.0), |a, s| {
            (a.0 + s.rate, a.1 + s.rate * s.square / s.total)
        });
        if load <= 0.0 || !rng.chance(load.min(MAX_LOAD)) {
            return 0.0;
        }
        rng.exp(square / load / (2.0 * (1.0 - load.min(MAX_LOAD))))
    }

    /// Accepted work that is not finished, in microseconds.
    pub fn backlog(&mut self, now: u64) -> u64 {
        self.advance(now);
        self.backlog as u64
    }

    /// Work offered and the peak backlog since the previous call, in microseconds.
    pub fn take_load(&mut self, now: u64) -> (f64, f64) {
        self.advance(now);
        let peak = std::mem::replace(&mut self.peak, self.backlog);
        (std::mem::take(&mut self.offered), peak)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn represented_work_is_conserved_when_it_exceeds_capacity() {
        let (mut q, mut rng) = (Queue::default(), Rng::new(1));
        // 199 unsimulated copies of 10 ms over 1 s: twice the capacity.
        q.represent(0, 0, 10_000.0, 200.0, 1_000_000);
        assert_eq!(q.backlog(1_000_000), 990_000);
        assert_eq!(q.push(1_000_000, 5_000.0, &mut rng), 1_995_000);
        // Nothing more arrives, so the backlog drains at full speed.
        assert_eq!(q.backlog(1_500_000), 495_000);
        let (offered, peak) = q.take_load(1_500_000);
        assert!((offered - 1_995_000.0).abs() < 1.0, "{offered}");
        assert!((peak - 995_000.0).abs() < 1.0, "{peak}");
    }

    #[test]
    fn load_below_capacity_delays_but_does_not_accumulate() {
        let (mut q, mut rng) = (Queue::default(), Rng::new(1));
        q.represent(0, 0, 10_000.0, 51.0, 1_000_000);
        assert_eq!(q.backlog(900_000), 0);
        // M/D/1 at 50% load: mean wait 0.5 * 10 ms / (2 * 0.5) = 5 ms.
        let runs = 20_000;
        let total: u64 = (0..runs)
            .map(|_| q.clone().push(900_000, 0.0, &mut rng) - 900_000)
            .sum();
        let mean = total as f64 / f64::from(runs);
        assert!((mean - 5_000.0).abs() < 250.0, "{mean}");
    }

    #[test]
    fn a_random_wait_runs_out_in_real_time_at_high_load() {
        // 95% load. A wait kept as backlog would drain at 5% speed and last 20 times longer.
        let mut rng = Rng::new(3);
        let mut seen = 0;
        for _ in 0..200 {
            let mut q = Queue::default();
            q.represent(0, 0, 1_000.0, 951.0, 1_000_000);
            let wait = q.push(100_000, 0.0, &mut rng) - 100_000;
            if (1_000..200_000).contains(&wait) {
                seen += 1;
                assert_eq!(q.backlog(100_000), 0);
                let later = 100_000 + wait / 2;
                assert!(q.push(later, 0.0, &mut rng) <= 100_000 + wait + 1);
            }
        }
        assert!(seen > 100, "{seen}");
    }

    #[test]
    fn overlapping_floods_keep_the_burst_moments_of_their_topic() {
        let mut q = Queue::default();
        for t in 0..4 {
            // Three frames at one instant, then a single frame of the next flood.
            for _ in 0..if t % 2 == 0 { 3 } else { 1 } {
                q.represent(t * 10, 0, 100.0, 2.0, 1_000);
            }
        }
        let s = q.shares[0];
        assert_eq!(s.total, 800.0);
        assert_eq!(s.square, 2.0 * 300.0 * 300.0 + 2.0 * 100.0 * 100.0);
    }

    #[test]
    fn small_arrivals_are_not_rounded_away() {
        let mut q = Queue::default();
        q.represent(0, 0, 0.9, 1_001.0, 600);
        // 1.5 units of work per microsecond, advanced one microsecond at a time.
        for t in 1..=600 {
            q.backlog(t);
        }
        assert!((q.backlog - 300.0).abs() < 1e-6, "{}", q.backlog);
    }

    #[test]
    fn an_unsampled_queue_is_plain_fifo() {
        let (mut q, mut rng) = (Queue::default(), Rng::new(1));
        assert_eq!(q.push(100, 50.0, &mut rng), 150);
        assert_eq!(q.push(100, 50.0, &mut rng), 200);
        assert_eq!(q.push(1_000, 50.0, &mut rng), 1_050);
    }
}
