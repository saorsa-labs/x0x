//! Kademlia id space over a sorted array. Routing tables are not stored: a node's
//! bucket for a target is drawn from the ids that share a longer prefix with the
//! target, which is what a converged table holds.

use crate::rng::Rng;

pub const K: usize = 20;
pub const ALPHA: usize = 3;

pub struct Ring {
    ids: Vec<(u64, u32)>,
}

impl Ring {
    pub fn new(mut ids: Vec<(u64, u32)>) -> Self {
        ids.sort_unstable();
        Self { ids }
    }

    /// Index range of the ids that share at least `bits` leading bits with `key`.
    pub fn prefix(&self, key: u64, bits: u32) -> (usize, usize) {
        if bits == 0 {
            return (0, self.ids.len());
        }
        let mask = u64::MAX << (64 - bits.min(64));
        let lo = key & mask;
        let hi = lo | !mask;
        (
            self.ids.partition_point(|x| x.0 < lo),
            self.ids.partition_point(|x| x.0 <= hi),
        )
    }

    /// The `k` nodes closest to `key` by XOR distance, nearest first.
    pub fn closest(&self, key: u64, k: usize) -> Vec<u32> {
        let mut bits = 0;
        while bits < 63 {
            let (lo, hi) = self.prefix(key, bits + 1);
            if hi - lo < k {
                break;
            }
            bits += 1;
        }
        let (lo, hi) = self.prefix(key, bits);
        let mut near: Vec<(u64, u32)> = self.ids[lo..hi]
            .iter()
            .map(|&(id, n)| (id ^ key, n))
            .collect();
        near.sort_unstable();
        near.truncate(k);
        near.into_iter().map(|x| x.1).collect()
    }

    pub fn pick(&self, range: (usize, usize), rng: &mut Rng) -> u32 {
        self.ids[range.0 + rng.below(range.1 - range.0)].1
    }
}
