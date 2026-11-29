//! Negentropy `O(d log N)` range-based set reconciliation for Wave 4 (`#2188`, P6).
//!
//! Replaces full-snapshot state exchanges (`O(N)`) with logarithmic range
//! fingerprint bisection using BLAKE3 over modulo-`2^256` additive ID
//! accumulators. Identical sets converge in 1 RTT (<80 bytes on the wire);
//! sets of size `N` with `d` differences converge in `O(d log_16 N)` rounds.
//!
//! Framing obeys ADR 0085 exact-body-consumption: messages start with
//! `X0XNEG` + version byte `1` followed by a `postcard`-encoded body with zero
//! trailing bytes allowed, and strict DoS caps on wire length, range count,
//! prefix length, ID counts, and reconciliation rounds.

use std::cmp::Ordering;
use std::collections::HashSet;

use serde::{Deserialize, Serialize};

/// Wire magic prefix for Negentropy reconciliation frames.
pub const NEGENTROPY_WIRE_PREFIX: &[u8] = b"X0XNEG";

/// Current Negentropy wire format version byte.
pub const NEGENTROPY_WIRE_VERSION: u8 = 1;

/// Hard upper bound on serialized Negentropy frame size (256 KiB).
pub const MAX_NEGENTROPY_WIRE_BYTES: usize = 256 * 1024;

/// Minimum allowed caller-configured frame budget (320 bytes).
///
/// Guarantees enough space for framing overhead, a preceding worst-case
/// 46-byte `Skip`, a chunked `Resolved` carrying at least one responder-only
/// ID alongside all echoed initiator IDs, a 61-byte finite `Fingerprint` tail,
/// and a terminating `Infinity` range without livelock.
pub const MIN_NEGENTROPY_FRAME_BYTES: usize = 320;

/// Hard cap on range entries in a single Negentropy message.
pub const MAX_NEGENTROPY_RANGES: usize = 1_024;

/// Hard cap on IDs inside a single `IdList` or `Resolved` range entry.
pub const MAX_NEGENTROPY_IDS_PER_RANGE: usize = 512;

/// Hard cap on total IDs across all range entries in one message.
pub const MAX_NEGENTROPY_TOTAL_IDS: usize = 4_096;

/// Maximum byte length of a finite bound's ID prefix (32 bytes).
pub const MAX_NEGENTROPY_PREFIX_LEN: usize = 32;

/// Hard cap on reconciliation rounds per session to prevent adversarial stalling.
///
/// For very large one-sided transfers over small frames, callers may apply the
/// `have_ids`/`need_ids` discovered so far and start a fresh session if
/// [`NegentropyError::MaxRoundsExceeded`] is returned.
pub const MAX_NEGENTROPY_ROUNDS: usize = 128;

/// Branching factor when splitting a differing fingerprint range.
pub const NEGENTROPY_SPLIT_FACTOR: usize = 16;

/// Maximum items emitted directly as an `IdList` when frame budget permits.
pub const NEGENTROPY_ID_LIST_THRESHOLD: usize = 16;

const NEGENTROPY_FP_DOMAIN: &[u8] = b"x0x.negentropy.v1.fp";

/// Worst-case encoded size of one finite `Bound` (enum tag + 10 B u64 varint +
/// 1 B vec len + 32 B prefix) + `Fingerprint` (1 B tag + 16 B digest).
const WORST_CASE_FP_RANGE_BYTES: usize = 61;

/// Reserved framing overhead (prefix + version + outer range-count varint +
/// worst-case terminating Infinity Fingerprint range + slack).
const FRAME_HEADER_AND_TAIL_RESERVE: usize = 48;

/// Errors produced during Negentropy encoding, decoding, or reconciliation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NegentropyError {
    /// Configured `max_frame_bytes` is outside `[MIN_NEGENTROPY_FRAME_BYTES, MAX_NEGENTROPY_WIRE_BYTES]`.
    #[error("invalid negentropy frame budget {0} bytes")]
    InvalidFrameBudget(usize),

    /// Wire frame exceeded configured or global maximum byte size.
    #[error("negentropy wire frame exceeds maximum size ({0} bytes)")]
    FrameTooLarge(usize),

    /// Wire frame missing `X0XNEG` prefix or version byte.
    #[error("invalid negentropy wire prefix")]
    InvalidPrefix,

    /// Wire version byte is not supported.
    #[error("unsupported negentropy wire version {0}")]
    UnsupportedVersion(u8),

    /// `postcard` deserialization failed.
    #[error("negentropy postcard decode failed: {0}")]
    Decode(String),

    /// Trailing bytes present after canonical `postcard` body (ADR 0085).
    #[error("negentropy wire frame contains {0} trailing byte(s)")]
    TrailingBytes(usize),

    /// Message has zero ranges or does not terminate at `Bound::Infinity`.
    #[error("negentropy message must be non-empty and terminate at Infinity")]
    InvalidRangeCoverage,

    /// Range count exceeded `MAX_NEGENTROPY_RANGES`.
    #[error("negentropy range count {0} exceeds maximum {MAX_NEGENTROPY_RANGES}")]
    TooManyRanges(usize),

    /// Bound ID prefix exceeded 32 bytes or contained non-canonical trailing zeros.
    #[error("invalid negentropy bound prefix")]
    InvalidBoundPrefix,

    /// Range upper bounds were not strictly monotonically increasing.
    #[error("negentropy range bounds are not strictly monotonic")]
    NonMonotonicBounds,

    /// Range ID list exceeded per-range or per-message DoS limits.
    #[error("negentropy ID count exceeds limit")]
    TooManyIds,

    /// Range ID list contained duplicate 32-byte IDs.
    #[error("negentropy ID list contains duplicate IDs")]
    DuplicateIds,

    /// Message contained a mode disallowed for the peer's role.
    #[error("unexpected negentropy range mode for session role")]
    UnexpectedMode,

    /// Session lifecycle call out of order (`initiate` called twice/on responder,
    /// or `reconcile` called on initiator before `initiate`).
    #[error("negentropy session called out of state")]
    InvalidSessionState,

    /// Reconciliation exceeded `MAX_NEGENTROPY_ROUNDS`.
    #[error("negentropy session exceeded maximum {MAX_NEGENTROPY_ROUNDS} rounds")]
    MaxRoundsExceeded,

    /// `postcard` serialization failed.
    #[error("negentropy encode failed: {0}")]
    Encode(String),
}

/// A single timestamped item in a reconciled set, canonically ordered by
/// `(timestamp, id)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NegentropyItem {
    /// Item timestamp (e.g. unix seconds or monotonic version epoch).
    pub timestamp: u64,
    /// 32-byte content or record identifier.
    pub id: [u8; 32],
}

impl NegentropyItem {
    /// Construct a new reconciliation item.
    #[must_use]
    pub const fn new(timestamp: u64, id: [u8; 32]) -> Self {
        Self { timestamp, id }
    }
}

/// Exclusive upper bound of a Negentropy range `[lower, upper)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NegentropyBound {
    /// Finite key boundary `(timestamp, zero_padded_32(id_prefix))`.
    Finite {
        /// Boundary timestamp.
        timestamp: u64,
        /// Minimal distinguishing ID prefix (0..=32 bytes, no trailing zeros).
        id_prefix: Vec<u8>,
    },
    /// Unbounded upper limit covering all remaining items.
    Infinity,
}

impl NegentropyBound {
    fn key(&self) -> Option<(u64, [u8; 32])> {
        match self {
            Self::Finite {
                timestamp,
                id_prefix,
            } => {
                let mut padded = [0u8; 32];
                let len = id_prefix.len().min(32);
                padded[..len].copy_from_slice(&id_prefix[..len]);
                Some((*timestamp, padded))
            }
            Self::Infinity => None,
        }
    }

    fn cmp_canonical(&self, other: &Self) -> Ordering {
        match (self.key(), other.key()) {
            (Some(a), Some(b)) => a.cmp(&b),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        }
    }

    fn minimal_between(prev: &NegentropyItem, curr: &NegentropyItem) -> Self {
        if curr.timestamp != prev.timestamp {
            return Self::Finite {
                timestamp: curr.timestamp,
                id_prefix: Vec::new(),
            };
        }
        let mut prefix_len = 0usize;
        while prefix_len < 32 && prev.id[prefix_len] == curr.id[prefix_len] {
            prefix_len += 1;
        }
        let take = (prefix_len + 1).min(32);
        Self::Finite {
            timestamp: curr.timestamp,
            id_prefix: curr.id[..take].to_vec(),
        }
    }

    fn exact_bound_wire_bytes(&self) -> usize {
        match self {
            Self::Infinity => 1,
            Self::Finite {
                timestamp,
                id_prefix,
            } => 1 + varint_len(*timestamp) + varint_len(id_prefix.len() as u64) + id_prefix.len(),
        }
    }
}

fn varint_len(mut value: u64) -> usize {
    let mut len = 1usize;
    while value >= 0x80 {
        value >>= 7;
        len += 1;
    }
    len
}

/// Payload for one range `[lower, upper)` inside a Negentropy frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NegentropyRangeMode {
    /// Range matched or already resolved; no further action needed.
    Skip,
    /// 16-byte BLAKE3 fingerprint of the modulo-`2^256` ID sum and item count.
    Fingerprint([u8; 16]),
    /// Complete set of sender IDs in this range.
    IdList(Vec<[u8; 32]>),
    /// Responder's exact symmetric diff against an initiator's `IdList`.
    Resolved {
        /// IDs the responder has that the initiator is missing.
        your_missing: Vec<[u8; 32]>,
        /// IDs the initiator sent that the responder is missing.
        my_missing: Vec<[u8; 32]>,
    },
}

impl NegentropyRangeMode {
    fn exact_mode_wire_bytes(&self) -> usize {
        match self {
            Self::Skip => 1,
            Self::Fingerprint(_) => 1 + 16,
            Self::IdList(ids) => 1 + varint_len(ids.len() as u64) + ids.len() * 32,
            Self::Resolved {
                your_missing,
                my_missing,
            } => {
                1 + varint_len(your_missing.len() as u64)
                    + your_missing.len() * 32
                    + varint_len(my_missing.len() as u64)
                    + my_missing.len() * 32
            }
        }
    }
}

/// A single range entry covering `[prev_upper, upper_bound)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NegentropyRange {
    /// Exclusive upper bound of this range.
    pub upper_bound: NegentropyBound,
    /// Reconciliation payload for this range.
    pub mode: NegentropyRangeMode,
}

impl NegentropyRange {
    fn exact_wire_bytes(&self) -> usize {
        self.upper_bound.exact_bound_wire_bytes() + self.mode.exact_mode_wire_bytes()
    }
}

/// Decoded Negentropy wire message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NegentropyMessage {
    /// Strictly monotonic ranges partitioning `[0, Infinity)`.
    pub ranges: Vec<NegentropyRange>,
}

fn id_to_u256(id: &[u8; 32]) -> [u64; 4] {
    let mut limbs = [0u64; 4];
    for (idx, chunk) in id.chunks_exact(8).enumerate() {
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(chunk);
        limbs[idx] = u64::from_le_bytes(bytes);
    }
    limbs
}

fn u256_to_le_bytes(limbs: [u64; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (idx, limb) in limbs.iter().enumerate() {
        out[idx * 8..(idx + 1) * 8].copy_from_slice(&limb.to_le_bytes());
    }
    out
}

fn add_u256(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    let mut out = [0u64; 4];
    let mut carry = 0u64;
    for i in 0..4 {
        let (sum1, c1) = a[i].overflowing_add(b[i]);
        let (sum2, c2) = sum1.overflowing_add(carry);
        out[i] = sum2;
        carry = u64::from(c1) + u64::from(c2);
    }
    out
}

fn sub_u256(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    let mut out = [0u64; 4];
    let mut borrow = 0u64;
    for i in 0..4 {
        let (diff1, b1) = a[i].overflowing_sub(b[i]);
        let (diff2, b2) = diff1.overflowing_sub(borrow);
        out[i] = diff2;
        borrow = u64::from(b1) + u64::from(b2);
    }
    out
}

/// Immutable sorted snapshot of timestamped items with `O(1)` range fingerprints.
#[derive(Debug, Clone)]
pub struct NegentropyStorage {
    items: Vec<NegentropyItem>,
    prefix_sums: Vec<[u64; 4]>,
    id_set: HashSet<[u8; 32]>,
}

impl NegentropyStorage {
    /// Build a canonical sorted snapshot with `O(1)` range fingerprint prefix sums.
    ///
    /// Every 32-byte `id` is unique within the snapshot: if the same `id` is
    /// supplied multiple times with different timestamps, the entry with the
    /// largest timestamp is retained.
    #[must_use]
    pub fn from_items<I: IntoIterator<Item = NegentropyItem>>(iter: I) -> Self {
        let mut raw: Vec<NegentropyItem> = iter.into_iter().collect();
        raw.sort_unstable_by(|a, b| a.id.cmp(&b.id).then_with(|| a.timestamp.cmp(&b.timestamp)));
        let mut items: Vec<NegentropyItem> = Vec::with_capacity(raw.len());
        for item in raw {
            if let Some(last) = items.last_mut() {
                if last.id == item.id {
                    *last = item;
                    continue;
                }
            }
            items.push(item);
        }
        items.sort_unstable();

        let mut prefix_sums = Vec::with_capacity(items.len() + 1);
        let mut acc = [0u64; 4];
        prefix_sums.push(acc);

        let mut id_set = HashSet::with_capacity(items.len());
        for item in &items {
            acc = add_u256(acc, id_to_u256(&item.id));
            prefix_sums.push(acc);
            id_set.insert(item.id);
        }

        Self {
            items,
            prefix_sums,
            id_set,
        }
    }

    /// Number of items in this snapshot.
    #[must_use]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Whether this snapshot contains zero items.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Returns `true` if `id` exists anywhere in this snapshot.
    #[must_use]
    pub fn contains_id(&self, id: &[u8; 32]) -> bool {
        self.id_set.contains(id)
    }

    /// Index of the first item `>= bound`.
    #[must_use]
    pub fn lower_bound(&self, bound: &NegentropyBound) -> usize {
        let Some((bt, padded)) = bound.key() else {
            return self.items.len();
        };
        let target = NegentropyItem::new(bt, padded);
        self.items.partition_point(|item| *item < target)
    }

    /// Compute the canonical 16-byte BLAKE3 range fingerprint over `items[lo..hi)` in `O(1)`.
    #[must_use]
    pub fn range_fingerprint(&self, lo: usize, hi: usize) -> [u8; 16] {
        let lo = lo.min(self.items.len());
        let hi = hi.min(self.items.len()).max(lo);
        let diff = sub_u256(self.prefix_sums[hi], self.prefix_sums[lo]);
        let count = (hi - lo) as u64;

        let mut hasher = blake3::Hasher::new();
        hasher.update(NEGENTROPY_FP_DOMAIN);
        hasher.update(&u256_to_le_bytes(diff));
        hasher.update(&count.to_le_bytes());
        let digest = hasher.finalize();
        let mut fp = [0u8; 16];
        fp.copy_from_slice(&digest.as_bytes()[..16]);
        fp
    }
}

/// Encode a validated [`NegentropyMessage`] with `X0XNEG` prefix and version byte.
pub fn encode_negentropy_message(
    message: &NegentropyMessage,
    max_frame_bytes: usize,
) -> Result<Vec<u8>, NegentropyError> {
    if !(MIN_NEGENTROPY_FRAME_BYTES..=MAX_NEGENTROPY_WIRE_BYTES).contains(&max_frame_bytes) {
        return Err(NegentropyError::InvalidFrameBudget(max_frame_bytes));
    }
    validate_message_structure(message)?;
    let body = postcard::to_stdvec(message).map_err(|e| NegentropyError::Encode(e.to_string()))?;
    let total_len = NEGENTROPY_WIRE_PREFIX.len() + 1 + body.len();
    if total_len > max_frame_bytes {
        return Err(NegentropyError::FrameTooLarge(total_len));
    }
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(NEGENTROPY_WIRE_PREFIX);
    out.push(NEGENTROPY_WIRE_VERSION);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Decode and strictly validate a Negentropy wire frame (ADR 0085 exact body consumption).
pub fn decode_negentropy_message(
    bytes: &[u8],
    max_frame_bytes: usize,
) -> Result<NegentropyMessage, NegentropyError> {
    if !(MIN_NEGENTROPY_FRAME_BYTES..=MAX_NEGENTROPY_WIRE_BYTES).contains(&max_frame_bytes) {
        return Err(NegentropyError::InvalidFrameBudget(max_frame_bytes));
    }
    if bytes.len() > max_frame_bytes {
        return Err(NegentropyError::FrameTooLarge(bytes.len()));
    }
    let rest = bytes
        .strip_prefix(NEGENTROPY_WIRE_PREFIX)
        .ok_or(NegentropyError::InvalidPrefix)?;
    let (&version, body) = rest.split_first().ok_or(NegentropyError::InvalidPrefix)?;
    if version != NEGENTROPY_WIRE_VERSION {
        return Err(NegentropyError::UnsupportedVersion(version));
    }
    let (message, trailing): (NegentropyMessage, &[u8]) =
        postcard::take_from_bytes(body).map_err(|e| NegentropyError::Decode(e.to_string()))?;
    if !trailing.is_empty() {
        return Err(NegentropyError::TrailingBytes(trailing.len()));
    }
    validate_message_structure(&message)?;
    Ok(message)
}

fn validate_unique_ids(ids: &[[u8; 32]]) -> Result<(), NegentropyError> {
    let mut seen = HashSet::with_capacity(ids.len());
    for id in ids {
        if !seen.insert(*id) {
            return Err(NegentropyError::DuplicateIds);
        }
    }
    Ok(())
}

fn validate_message_structure(message: &NegentropyMessage) -> Result<(), NegentropyError> {
    if message.ranges.is_empty() {
        return Err(NegentropyError::InvalidRangeCoverage);
    }
    if message.ranges.len() > MAX_NEGENTROPY_RANGES {
        return Err(NegentropyError::TooManyRanges(message.ranges.len()));
    }
    let mut prev_bound: Option<&NegentropyBound> = None;
    let mut total_ids = 0usize;
    let last_idx = message.ranges.len() - 1;

    for (idx, range) in message.ranges.iter().enumerate() {
        match &range.upper_bound {
            NegentropyBound::Finite { id_prefix, .. } => {
                if id_prefix.len() > MAX_NEGENTROPY_PREFIX_LEN || id_prefix.last() == Some(&0u8) {
                    return Err(NegentropyError::InvalidBoundPrefix);
                }
                if idx == last_idx {
                    return Err(NegentropyError::InvalidRangeCoverage);
                }
            }
            NegentropyBound::Infinity => {
                if idx != last_idx {
                    return Err(NegentropyError::InvalidRangeCoverage);
                }
            }
        }
        if let Some(prev) = prev_bound {
            if prev.cmp_canonical(&range.upper_bound) != Ordering::Less {
                return Err(NegentropyError::NonMonotonicBounds);
            }
        }
        prev_bound = Some(&range.upper_bound);

        match &range.mode {
            NegentropyRangeMode::Skip | NegentropyRangeMode::Fingerprint(_) => {}
            NegentropyRangeMode::IdList(ids) => {
                if ids.len() > MAX_NEGENTROPY_IDS_PER_RANGE {
                    return Err(NegentropyError::TooManyIds);
                }
                total_ids = total_ids.saturating_add(ids.len());
                if total_ids > MAX_NEGENTROPY_TOTAL_IDS {
                    return Err(NegentropyError::TooManyIds);
                }
                validate_unique_ids(ids)?;
            }
            NegentropyRangeMode::Resolved {
                your_missing,
                my_missing,
            } => {
                let count = your_missing.len().saturating_add(my_missing.len());
                if count > MAX_NEGENTROPY_IDS_PER_RANGE {
                    return Err(NegentropyError::TooManyIds);
                }
                total_ids = total_ids.saturating_add(count);
                if total_ids > MAX_NEGENTROPY_TOTAL_IDS {
                    return Err(NegentropyError::TooManyIds);
                }
                validate_unique_ids(your_missing)?;
                validate_unique_ids(my_missing)?;
                let your_set: HashSet<[u8; 32]> = your_missing.iter().copied().collect();
                if my_missing.iter().any(|id| your_set.contains(id)) {
                    return Err(NegentropyError::DuplicateIds);
                }
            }
        }
    }
    Ok(())
}

/// Role of a participant in a Negentropy reconciliation session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NegentropyRole {
    /// Drives reconciliation and collects the exact symmetric difference.
    Initiator,
    /// Answers initiator range queries with fingerprints, ID lists, or diffs.
    Responder,
}

/// Output of a single [`NegentropySession::reconcile`] step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconcileStep {
    /// Next wire frame to send to the remote peer, or `None` when the initiator
    /// has completed reconciliation.
    pub next_message: Option<Vec<u8>>,
    /// Newly discovered local IDs that the remote peer lacks (deduplicated across steps).
    pub have_ids: Vec<[u8; 32]>,
    /// Newly discovered remote IDs that the local storage lacks (deduplicated across steps).
    pub need_ids: Vec<[u8; 32]>,
    /// `true` when all ranges have converged.
    pub done: bool,
}

/// Stateful Negentropy range-reconciliation session.
#[derive(Debug, Clone)]
pub struct NegentropySession {
    storage: NegentropyStorage,
    role: NegentropyRole,
    max_frame_bytes: usize,
    initiated: bool,
    rounds: usize,
    reported_have: HashSet<[u8; 32]>,
    reported_need: HashSet<[u8; 32]>,
}

impl NegentropySession {
    /// Create a new session with the given role, storage snapshot, and frame budget.
    pub fn new(
        storage: NegentropyStorage,
        role: NegentropyRole,
        max_frame_bytes: usize,
    ) -> Result<Self, NegentropyError> {
        if !(MIN_NEGENTROPY_FRAME_BYTES..=MAX_NEGENTROPY_WIRE_BYTES).contains(&max_frame_bytes) {
            return Err(NegentropyError::InvalidFrameBudget(max_frame_bytes));
        }
        Ok(Self {
            storage,
            role,
            max_frame_bytes,
            initiated: false,
            rounds: 0,
            reported_have: HashSet::new(),
            reported_need: HashSet::new(),
        })
    }

    /// Create an initiator session with the configured `max_frame_bytes` budget.
    pub fn new_initiator(
        storage: NegentropyStorage,
        max_frame_bytes: usize,
    ) -> Result<Self, NegentropyError> {
        Self::new(storage, NegentropyRole::Initiator, max_frame_bytes)
    }

    /// Create a responder session with the configured `max_frame_bytes` budget.
    pub fn new_responder(
        storage: NegentropyStorage,
        max_frame_bytes: usize,
    ) -> Result<Self, NegentropyError> {
        Self::new(storage, NegentropyRole::Responder, max_frame_bytes)
    }

    /// Maximum `IdList` length an initiator may emit so the responder is
    /// guaranteed room inside `max_frame_bytes` for `Resolved` (with at least
    /// one `your_missing` plus all `my_missing` IDs) or a chunked split even
    /// after a worst-case preceding `Skip` and finite `Fingerprint` tail.
    fn max_id_list_count(&self) -> usize {
        let usable = self
            .max_frame_bytes
            .saturating_sub(FRAME_HEADER_AND_TAIL_RESERVE);
        match self.role {
            NegentropyRole::Initiator => {
                // Worst-case responder reply overhead: 46 B preceding Skip +
                // 48 B Resolved header/bound + 61 B finite Fingerprint tail = 155 B.
                let safe_for_reply = usable.saturating_sub(156) / 32;
                safe_for_reply
                    .saturating_sub(1)
                    .clamp(1, NEGENTROPY_ID_LIST_THRESHOLD)
            }
            NegentropyRole::Responder => {
                let safe = usable.saturating_sub(64) / 32;
                safe.clamp(1, NEGENTROPY_ID_LIST_THRESHOLD)
            }
        }
    }

    fn record_have(&mut self, id: [u8; 32], out: &mut Vec<[u8; 32]>) {
        if self.reported_have.insert(id) {
            out.push(id);
        }
    }

    fn record_need(&mut self, id: [u8; 32], out: &mut Vec<[u8; 32]>) {
        if self.reported_need.insert(id) {
            out.push(id);
        }
    }

    /// Produce the initial Negentropy wire message (initiator only).
    pub fn initiate(&mut self) -> Result<Vec<u8>, NegentropyError> {
        if self.role != NegentropyRole::Initiator || self.initiated {
            return Err(NegentropyError::InvalidSessionState);
        }
        self.initiated = true;
        let id_cap = self.max_id_list_count();
        let mode = if self.storage.len() <= id_cap {
            let ids: Vec<[u8; 32]> = self.storage.items.iter().map(|i| i.id).collect();
            NegentropyRangeMode::IdList(ids)
        } else {
            NegentropyRangeMode::Fingerprint(self.storage.range_fingerprint(0, self.storage.len()))
        };
        let msg = NegentropyMessage {
            ranges: vec![NegentropyRange {
                upper_bound: NegentropyBound::Infinity,
                mode,
            }],
        };
        encode_negentropy_message(&msg, self.max_frame_bytes)
    }

    /// Process an incoming Negentropy wire frame and produce the next step.
    pub fn reconcile(&mut self, incoming: &[u8]) -> Result<ReconcileStep, NegentropyError> {
        if self.role == NegentropyRole::Initiator && !self.initiated {
            return Err(NegentropyError::InvalidSessionState);
        }
        if self.rounds >= MAX_NEGENTROPY_ROUNDS {
            return Err(NegentropyError::MaxRoundsExceeded);
        }
        self.rounds += 1;

        let msg = decode_negentropy_message(incoming, self.max_frame_bytes)?;
        let mut have_ids = Vec::new();
        let mut need_ids = Vec::new();
        let mut out_ranges: Vec<NegentropyRange> = Vec::new();

        // Reserve framing prefix + version + range count varint + terminating
        // Infinity Fingerprint range so every push strictly stays within budget.
        let usable_budget = self
            .max_frame_bytes
            .saturating_sub(FRAME_HEADER_AND_TAIL_RESERVE);
        let id_list_cap = self.max_id_list_count();
        let mut used_bytes = 0usize;
        let mut used_ids = 0usize;
        let mut lower_idx = 0usize;

        for (idx, range) in msg.ranges.iter().enumerate() {
            let upper_idx = self.storage.lower_bound(&range.upper_bound);
            let remaining_ranges_cap = MAX_NEGENTROPY_RANGES.saturating_sub(out_ranges.len() + 1);
            let is_last = idx + 1 == msg.ranges.len();

            if remaining_ranges_cap == 0 {
                let tail_fp = self
                    .storage
                    .range_fingerprint(lower_idx, self.storage.len());
                out_ranges.push(NegentropyRange {
                    upper_bound: NegentropyBound::Infinity,
                    mode: NegentropyRangeMode::Fingerprint(tail_fp),
                });
                break;
            }

            let range_tail_cost = NegentropyRange {
                upper_bound: range.upper_bound.clone(),
                mode: NegentropyRangeMode::Skip,
            }
            .exact_wire_bytes();
            if !is_last && used_bytes + range_tail_cost > usable_budget {
                let tail_fp = self
                    .storage
                    .range_fingerprint(lower_idx, self.storage.len());
                out_ranges.push(NegentropyRange {
                    upper_bound: NegentropyBound::Infinity,
                    mode: NegentropyRangeMode::Fingerprint(tail_fp),
                });
                break;
            }

            match &range.mode {
                NegentropyRangeMode::Skip => {
                    if !try_push_skip(
                        &mut out_ranges,
                        range.upper_bound.clone(),
                        &mut used_bytes,
                        usable_budget,
                    ) {
                        let tail_fp = self
                            .storage
                            .range_fingerprint(lower_idx, self.storage.len());
                        out_ranges.push(NegentropyRange {
                            upper_bound: NegentropyBound::Infinity,
                            mode: NegentropyRangeMode::Fingerprint(tail_fp),
                        });
                        break;
                    }
                }
                NegentropyRangeMode::Resolved {
                    your_missing,
                    my_missing,
                } => {
                    if self.role != NegentropyRole::Initiator {
                        return Err(NegentropyError::UnexpectedMode);
                    }
                    let local_range_set: HashSet<[u8; 32]> = self.storage.items
                        [lower_idx..upper_idx]
                        .iter()
                        .map(|i| i.id)
                        .collect();
                    for id in your_missing {
                        if !self.storage.contains_id(id) {
                            self.record_need(*id, &mut need_ids);
                        }
                    }
                    for id in my_missing {
                        if local_range_set.contains(id) {
                            self.record_have(*id, &mut have_ids);
                        }
                    }
                    if !try_push_skip(
                        &mut out_ranges,
                        range.upper_bound.clone(),
                        &mut used_bytes,
                        usable_budget,
                    ) {
                        let tail_fp = self
                            .storage
                            .range_fingerprint(upper_idx, self.storage.len());
                        out_ranges.push(NegentropyRange {
                            upper_bound: NegentropyBound::Infinity,
                            mode: NegentropyRangeMode::Fingerprint(tail_fp),
                        });
                        break;
                    }
                }
                NegentropyRangeMode::IdList(peer_ids) => {
                    let peer_set: HashSet<[u8; 32]> = peer_ids.iter().copied().collect();
                    let local_slice = &self.storage.items[lower_idx..upper_idx];

                    let mut range_need = Vec::new();
                    for id in peer_ids {
                        if !self.storage.contains_id(id) {
                            range_need.push(*id);
                        }
                    }

                    let mut range_have = Vec::new();
                    for item in local_slice {
                        if !peer_set.contains(&item.id) {
                            range_have.push(item.id);
                        }
                    }

                    match self.role {
                        NegentropyRole::Initiator => {
                            for id in range_have {
                                self.record_have(id, &mut have_ids);
                            }
                            for id in range_need {
                                self.record_need(id, &mut need_ids);
                            }
                            if !try_push_skip(
                                &mut out_ranges,
                                range.upper_bound.clone(),
                                &mut used_bytes,
                                usable_budget,
                            ) {
                                let tail_fp = self
                                    .storage
                                    .range_fingerprint(upper_idx, self.storage.len());
                                out_ranges.push(NegentropyRange {
                                    upper_bound: NegentropyBound::Infinity,
                                    mode: NegentropyRangeMode::Fingerprint(tail_fp),
                                });
                                break;
                            }
                        }
                        NegentropyRole::Responder => {
                            if range_have.is_empty() && range_need.is_empty() {
                                if !try_push_skip(
                                    &mut out_ranges,
                                    range.upper_bound.clone(),
                                    &mut used_bytes,
                                    usable_budget,
                                ) {
                                    let tail_fp = self
                                        .storage
                                        .range_fingerprint(upper_idx, self.storage.len());
                                    out_ranges.push(NegentropyRange {
                                        upper_bound: NegentropyBound::Infinity,
                                        mode: NegentropyRangeMode::Fingerprint(tail_fp),
                                    });
                                    break;
                                }
                            } else {
                                let total_diff = range_have.len() + range_need.len();
                                let full_resolved = NegentropyRange {
                                    upper_bound: range.upper_bound.clone(),
                                    mode: NegentropyRangeMode::Resolved {
                                        your_missing: range_have.clone(),
                                        my_missing: range_need.clone(),
                                    },
                                };
                                let est = full_resolved.exact_wire_bytes();
                                if total_diff <= MAX_NEGENTROPY_IDS_PER_RANGE
                                    && used_ids + total_diff <= MAX_NEGENTROPY_TOTAL_IDS
                                    && used_bytes + est <= usable_budget
                                {
                                    for id in range_have {
                                        self.record_have(id, &mut have_ids);
                                    }
                                    for id in range_need {
                                        self.record_need(id, &mut need_ids);
                                    }
                                    used_bytes += est;
                                    used_ids += total_diff;
                                    out_ranges.push(full_resolved);
                                } else {
                                    let tail_bound_cost =
                                        range.upper_bound.exact_bound_wire_bytes() + 17;
                                    let avail_for_chunk = usable_budget
                                        .saturating_sub(used_bytes)
                                        .saturating_sub(tail_bound_cost);
                                    let max_by_bytes = avail_for_chunk.saturating_sub(48) / 32;
                                    let max_by_ids = MAX_NEGENTROPY_IDS_PER_RANGE
                                        .min(MAX_NEGENTROPY_TOTAL_IDS.saturating_sub(used_ids));
                                    let chunk_cap = max_by_bytes.min(max_by_ids);

                                    let mut emitted = false;
                                    if chunk_cap > range_need.len()
                                        && local_slice.len() >= 2
                                        && remaining_ranges_cap >= 2
                                    {
                                        let have_cap = chunk_cap - range_need.len();
                                        let mut chunk_have = Vec::new();
                                        let mut cut_rel = 0usize;
                                        while cut_rel < local_slice.len()
                                            && chunk_have.len() < have_cap
                                        {
                                            let id = local_slice[cut_rel].id;
                                            if !peer_set.contains(&id) {
                                                chunk_have.push(id);
                                            }
                                            cut_rel += 1;
                                        }
                                        if cut_rel > 0 && cut_rel < local_slice.len() {
                                            let split_bound = NegentropyBound::minimal_between(
                                                &local_slice[cut_rel - 1],
                                                &local_slice[cut_rel],
                                            );
                                            let chunk_resolved = NegentropyRange {
                                                upper_bound: split_bound,
                                                mode: NegentropyRangeMode::Resolved {
                                                    your_missing: chunk_have.clone(),
                                                    my_missing: range_need.clone(),
                                                },
                                            };
                                            let tail_fp = self
                                                .storage
                                                .range_fingerprint(lower_idx + cut_rel, upper_idx);
                                            let tail_range = NegentropyRange {
                                                upper_bound: range.upper_bound.clone(),
                                                mode: NegentropyRangeMode::Fingerprint(tail_fp),
                                            };
                                            let combined_cost = chunk_resolved.exact_wire_bytes()
                                                + tail_range.exact_wire_bytes();
                                            if used_bytes + combined_cost <= usable_budget {
                                                for id in &chunk_have {
                                                    self.record_have(*id, &mut have_ids);
                                                }
                                                for id in &range_need {
                                                    self.record_need(*id, &mut need_ids);
                                                }
                                                used_ids += chunk_have.len() + range_need.len();
                                                used_bytes += combined_cost;
                                                out_ranges.push(chunk_resolved);
                                                out_ranges.push(tail_range);
                                                emitted = true;
                                            }
                                        }
                                    }

                                    if !emitted {
                                        let local_len = upper_idx - lower_idx;
                                        let avail = usable_budget.saturating_sub(used_bytes);
                                        let split_buckets = NEGENTROPY_SPLIT_FACTOR
                                            .min(local_len)
                                            .min(remaining_ranges_cap)
                                            .min(avail / WORST_CASE_FP_RANGE_BYTES);
                                        if split_buckets >= 2 {
                                            let base = local_len / split_buckets;
                                            let extra = local_len % split_buckets;
                                            let mut cursor = lower_idx;
                                            let mut truncated = false;
                                            for b in 0..split_buckets {
                                                let bucket_len = base + usize::from(b < extra);
                                                let next_cursor = cursor + bucket_len;
                                                let bound = if b + 1 == split_buckets {
                                                    range.upper_bound.clone()
                                                } else {
                                                    NegentropyBound::minimal_between(
                                                        &self.storage.items[next_cursor - 1],
                                                        &self.storage.items[next_cursor],
                                                    )
                                                };
                                                let sub_fp = self
                                                    .storage
                                                    .range_fingerprint(cursor, next_cursor);
                                                let sub_range = NegentropyRange {
                                                    upper_bound: bound,
                                                    mode: NegentropyRangeMode::Fingerprint(sub_fp),
                                                };
                                                let cost = sub_range.exact_wire_bytes();
                                                if used_bytes + cost > usable_budget {
                                                    let tail_fp = self.storage.range_fingerprint(
                                                        cursor,
                                                        self.storage.len(),
                                                    );
                                                    out_ranges.push(NegentropyRange {
                                                        upper_bound: NegentropyBound::Infinity,
                                                        mode: NegentropyRangeMode::Fingerprint(
                                                            tail_fp,
                                                        ),
                                                    });
                                                    truncated = true;
                                                    break;
                                                }
                                                used_bytes += cost;
                                                out_ranges.push(sub_range);
                                                cursor = next_cursor;
                                            }
                                            if truncated {
                                                break;
                                            }
                                        } else {
                                            let fp = self
                                                .storage
                                                .range_fingerprint(lower_idx, upper_idx);
                                            let fp_range = NegentropyRange {
                                                upper_bound: range.upper_bound.clone(),
                                                mode: NegentropyRangeMode::Fingerprint(fp),
                                            };
                                            let fp_cost = fp_range.exact_wire_bytes();
                                            if used_bytes + fp_cost <= usable_budget {
                                                used_bytes += fp_cost;
                                                out_ranges.push(fp_range);
                                            } else {
                                                let tail_fp = self.storage.range_fingerprint(
                                                    lower_idx,
                                                    self.storage.len(),
                                                );
                                                out_ranges.push(NegentropyRange {
                                                    upper_bound: NegentropyBound::Infinity,
                                                    mode: NegentropyRangeMode::Fingerprint(tail_fp),
                                                });
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                NegentropyRangeMode::Fingerprint(peer_fp) => {
                    let local_fp = self.storage.range_fingerprint(lower_idx, upper_idx);
                    if local_fp == *peer_fp {
                        if !try_push_skip(
                            &mut out_ranges,
                            range.upper_bound.clone(),
                            &mut used_bytes,
                            usable_budget,
                        ) {
                            let tail_fp = self
                                .storage
                                .range_fingerprint(lower_idx, self.storage.len());
                            out_ranges.push(NegentropyRange {
                                upper_bound: NegentropyBound::Infinity,
                                mode: NegentropyRangeMode::Fingerprint(tail_fp),
                            });
                            break;
                        }
                    } else {
                        let count = upper_idx - lower_idx;
                        let ids_candidate_cost = range.upper_bound.exact_bound_wire_bytes()
                            + 1
                            + varint_len(count as u64)
                            + count * 32;
                        let responder_reply_room_ok = self.role != NegentropyRole::Initiator
                            || used_bytes == 0
                            || used_bytes.saturating_add(156 + (count + 1) * 32) <= usable_budget;
                        if count <= id_list_cap
                            && responder_reply_room_ok
                            && used_ids + count <= MAX_NEGENTROPY_TOTAL_IDS
                            && used_bytes + ids_candidate_cost <= usable_budget
                        {
                            let ids: Vec<[u8; 32]> = self.storage.items[lower_idx..upper_idx]
                                .iter()
                                .map(|i| i.id)
                                .collect();
                            used_ids += ids.len();
                            used_bytes += ids_candidate_cost;
                            out_ranges.push(NegentropyRange {
                                upper_bound: range.upper_bound.clone(),
                                mode: NegentropyRangeMode::IdList(ids),
                            });
                        } else {
                            let avail = usable_budget.saturating_sub(used_bytes);
                            let max_buckets_by_bytes = avail / WORST_CASE_FP_RANGE_BYTES;
                            let max_buckets = NEGENTROPY_SPLIT_FACTOR
                                .min(count)
                                .min(remaining_ranges_cap)
                                .min(max_buckets_by_bytes);

                            if max_buckets <= 1 {
                                let fp_range = NegentropyRange {
                                    upper_bound: range.upper_bound.clone(),
                                    mode: NegentropyRangeMode::Fingerprint(local_fp),
                                };
                                let fp_cost = fp_range.exact_wire_bytes();
                                if used_bytes + fp_cost <= usable_budget {
                                    used_bytes += fp_cost;
                                    out_ranges.push(fp_range);
                                } else {
                                    let tail_fp = self
                                        .storage
                                        .range_fingerprint(lower_idx, self.storage.len());
                                    out_ranges.push(NegentropyRange {
                                        upper_bound: NegentropyBound::Infinity,
                                        mode: NegentropyRangeMode::Fingerprint(tail_fp),
                                    });
                                    break;
                                }
                            } else {
                                let base = count / max_buckets;
                                let extra = count % max_buckets;
                                let mut cursor = lower_idx;
                                let mut truncated = false;
                                for b in 0..max_buckets {
                                    let bucket_len = base + usize::from(b < extra);
                                    let next_cursor = cursor + bucket_len;
                                    let bound = if b + 1 == max_buckets {
                                        range.upper_bound.clone()
                                    } else {
                                        NegentropyBound::minimal_between(
                                            &self.storage.items[next_cursor - 1],
                                            &self.storage.items[next_cursor],
                                        )
                                    };
                                    let sub_fp =
                                        self.storage.range_fingerprint(cursor, next_cursor);
                                    let sub_range = NegentropyRange {
                                        upper_bound: bound,
                                        mode: NegentropyRangeMode::Fingerprint(sub_fp),
                                    };
                                    let cost = sub_range.exact_wire_bytes();
                                    if used_bytes + cost > usable_budget {
                                        let tail_fp = self
                                            .storage
                                            .range_fingerprint(cursor, self.storage.len());
                                        out_ranges.push(NegentropyRange {
                                            upper_bound: NegentropyBound::Infinity,
                                            mode: NegentropyRangeMode::Fingerprint(tail_fp),
                                        });
                                        truncated = true;
                                        break;
                                    }
                                    used_bytes += cost;
                                    out_ranges.push(sub_range);
                                    cursor = next_cursor;
                                }
                                if truncated {
                                    break;
                                }
                            }
                        }
                    }
                }
            }

            lower_idx = upper_idx;
            if is_last {
                break;
            }
        }

        if out_ranges
            .last()
            .is_none_or(|r| r.upper_bound != NegentropyBound::Infinity)
        {
            let tail_fp = self
                .storage
                .range_fingerprint(lower_idx, self.storage.len());
            out_ranges.push(NegentropyRange {
                upper_bound: NegentropyBound::Infinity,
                mode: NegentropyRangeMode::Fingerprint(tail_fp),
            });
        }

        let all_skips = out_ranges
            .iter()
            .all(|r| matches!(r.mode, NegentropyRangeMode::Skip));
        if all_skips {
            let done = true;
            let next_message = match self.role {
                NegentropyRole::Initiator => None,
                NegentropyRole::Responder => {
                    let skip_msg = NegentropyMessage {
                        ranges: vec![NegentropyRange {
                            upper_bound: NegentropyBound::Infinity,
                            mode: NegentropyRangeMode::Skip,
                        }],
                    };
                    Some(encode_negentropy_message(&skip_msg, self.max_frame_bytes)?)
                }
            };
            return Ok(ReconcileStep {
                next_message,
                have_ids,
                need_ids,
                done,
            });
        }

        let out_msg = NegentropyMessage { ranges: out_ranges };
        let encoded = encode_negentropy_message(&out_msg, self.max_frame_bytes)?;
        Ok(ReconcileStep {
            next_message: Some(encoded),
            have_ids,
            need_ids,
            done: false,
        })
    }
}

fn try_push_skip(
    out_ranges: &mut Vec<NegentropyRange>,
    upper_bound: NegentropyBound,
    used_bytes: &mut usize,
    usable_budget: usize,
) -> bool {
    if let Some(last) = out_ranges.last_mut() {
        if matches!(last.mode, NegentropyRangeMode::Skip) {
            let old_cost = last.exact_wire_bytes();
            let new_cost = upper_bound.exact_bound_wire_bytes() + 1;
            let candidate_used = used_bytes.saturating_sub(old_cost) + new_cost;
            if candidate_used > usable_budget {
                return false;
            }
            last.upper_bound = upper_bound;
            *used_bytes = candidate_used;
            return true;
        }
    }
    let range = NegentropyRange {
        upper_bound,
        mode: NegentropyRangeMode::Skip,
    };
    let cost = range.exact_wire_bytes();
    if *used_bytes + cost > usable_budget {
        return false;
    }
    *used_bytes += cost;
    out_ranges.push(range);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_id(seed: u64) -> [u8; 32] {
        *blake3::hash(&seed.to_le_bytes()).as_bytes()
    }

    fn run_pair(
        initiator_items: Vec<NegentropyItem>,
        responder_items: Vec<NegentropyItem>,
        max_frame_bytes: usize,
    ) -> (HashSet<[u8; 32]>, HashSet<[u8; 32]>, usize, usize) {
        let mut init = NegentropySession::new_initiator(
            NegentropyStorage::from_items(initiator_items),
            max_frame_bytes,
        )
        .expect("initiator");
        let mut resp = NegentropySession::new_responder(
            NegentropyStorage::from_items(responder_items),
            max_frame_bytes,
        )
        .expect("responder");

        let mut init_have = HashSet::new();
        let mut init_need = HashSet::new();
        let mut resp_have = HashSet::new();
        let mut resp_need = HashSet::new();
        let mut wire_bytes = 0usize;
        let mut rounds = 0usize;

        let mut msg = init.initiate().expect("initiate");
        loop {
            rounds += 1;
            assert!(
                rounds <= MAX_NEGENTROPY_ROUNDS,
                "reconciliation did not converge within {MAX_NEGENTROPY_ROUNDS} rounds"
            );
            assert!(
                msg.len() <= max_frame_bytes,
                "initiator frame exceeded budget ({} > {})",
                msg.len(),
                max_frame_bytes
            );
            wire_bytes += msg.len();

            let resp_step = resp.reconcile(&msg).expect("responder reconcile");
            for id in resp_step.have_ids {
                assert!(resp_have.insert(id), "responder reported duplicate have_id");
            }
            for id in resp_step.need_ids {
                assert!(resp_need.insert(id), "responder reported duplicate need_id");
            }
            let reply = resp_step.next_message.expect("responder always replies");
            assert!(
                reply.len() <= max_frame_bytes,
                "responder frame exceeded budget ({} > {})",
                reply.len(),
                max_frame_bytes
            );
            wire_bytes += reply.len();

            let init_step = init.reconcile(&reply).expect("initiator reconcile");
            for id in init_step.have_ids {
                assert!(init_have.insert(id), "initiator reported duplicate have_id");
            }
            for id in init_step.need_ids {
                assert!(init_need.insert(id), "initiator reported duplicate need_id");
            }

            if init_step.done {
                assert!(init_step.next_message.is_none());
                break;
            }
            msg = init_step.next_message.expect("next initiator message");
        }
        (init_have, init_need, rounds, wire_bytes)
    }

    #[test]
    fn identical_large_sets_converge_in_one_round_with_minimal_bytes() {
        let items: Vec<_> = (0u64..10_000)
            .map(|i| NegentropyItem::new(1_700_000_000 + i, make_id(i)))
            .collect();
        let (have, need, rounds, wire_bytes) = run_pair(items.clone(), items, 64 * 1024);
        assert!(have.is_empty());
        assert!(need.is_empty());
        assert_eq!(rounds, 1);
        assert!(wire_bytes < 80, "expected <80 wire bytes, got {wire_bytes}");
    }

    #[test]
    fn ten_thousand_item_sets_with_sparse_differences_reconcile_logarithmically() {
        let mut a: Vec<_> = (0u64..10_000)
            .map(|i| NegentropyItem::new(1_700_000_000 + i, make_id(i)))
            .collect();
        let mut b = a.clone();

        let only_a_seeds = [100_001u64, 100_002, 100_003];
        let only_b_seeds = [200_001u64, 200_002];
        for &s in &only_a_seeds {
            a.push(NegentropyItem::new(1_700_001_000 + (s % 5_000), make_id(s)));
        }
        for &s in &only_b_seeds {
            b.push(NegentropyItem::new(1_700_002_000 + (s % 5_000), make_id(s)));
        }

        let (have, need, rounds, wire_bytes) = run_pair(a, b, 64 * 1024);
        let expected_have: HashSet<_> = only_a_seeds.iter().map(|&s| make_id(s)).collect();
        let expected_need: HashSet<_> = only_b_seeds.iter().map(|&s| make_id(s)).collect();
        assert_eq!(have, expected_have);
        assert_eq!(need, expected_need);
        assert!(rounds <= 6, "expected O(log_16 N) rounds, got {rounds}");
        assert!(
            wire_bytes < 8_192,
            "expected logarithmic wire bytes (<8 KiB vs 320 KiB snapshot), got {wire_bytes}"
        );
    }

    #[test]
    fn small_frame_budgets_never_livelock_across_asymmetric_and_disjoint_sets() {
        let cases: Vec<(Vec<NegentropyItem>, Vec<NegentropyItem>)> = vec![
            (
                Vec::new(),
                (0u64..10)
                    .map(|i| NegentropyItem::new(100 + i, make_id(i)))
                    .collect(),
            ),
            (
                (0u64..6)
                    .map(|i| NegentropyItem::new(100 + i, make_id(i)))
                    .collect(),
                vec![NegentropyItem::new(500, make_id(999))],
            ),
            (
                (0u64..16)
                    .map(|i| NegentropyItem::new(100 + i, make_id(i)))
                    .collect(),
                vec![NegentropyItem::new(500, make_id(999))],
            ),
            (
                (0u64..12)
                    .map(|i| NegentropyItem::new(1_700_000_000_000 + i * 2, make_id(i * 2)))
                    .collect(),
                (0u64..12)
                    .map(|i| NegentropyItem::new(1_700_000_000_000 + i * 2 + 1, make_id(i * 2 + 1)))
                    .collect(),
            ),
            (
                (0u64..20)
                    .map(|i| NegentropyItem::new(u64::MAX - 100 + i * 2, make_id(10_000 + i * 2)))
                    .collect(),
                (0u64..20)
                    .map(|i| {
                        NegentropyItem::new(u64::MAX - 100 + i * 2 + 1, make_id(10_000 + i * 2 + 1))
                    })
                    .collect(),
            ),
            (
                (0u64..12)
                    .map(|i| {
                        let mut id = [0xAAu8; 32];
                        id[31] = (i * 2) as u8;
                        NegentropyItem::new(u64::MAX - 5, id)
                    })
                    .collect(),
                (0u64..12)
                    .map(|i| {
                        let mut id = [0xAAu8; 32];
                        id[31] = (i * 2 + 1) as u8;
                        NegentropyItem::new(u64::MAX - 5, id)
                    })
                    .collect(),
            ),
        ];

        for budget in [320usize, 321, 352, 512, 580, 1_024, 4_096] {
            for (a, b) in &cases {
                let set_a: HashSet<_> = a.iter().map(|i| i.id).collect();
                let set_b: HashSet<_> = b.iter().map(|i| i.id).collect();
                let expected_have: HashSet<_> = set_a.difference(&set_b).copied().collect();
                let expected_need: HashSet<_> = set_b.difference(&set_a).copied().collect();
                let (have, need, _, _) = run_pair(a.clone(), b.clone(), budget);
                assert_eq!(have, expected_have, "have mismatch at budget {budget}");
                assert_eq!(need, expected_need, "need mismatch at budget {budget}");
            }
        }
    }

    #[test]
    fn duplicate_id_with_multiple_timestamps_keeps_latest_and_reconciles_cleanly() {
        let shared = make_id(77);
        let a = vec![
            NegentropyItem::new(10, shared),
            NegentropyItem::new(25, shared),
            NegentropyItem::new(30, make_id(1)),
        ];
        let b = vec![
            NegentropyItem::new(25, shared),
            NegentropyItem::new(40, make_id(2)),
        ];
        let storage = NegentropyStorage::from_items(a.clone());
        assert_eq!(storage.len(), 2);
        let (have, need, _, _) = run_pair(a, b, MIN_NEGENTROPY_FRAME_BYTES);
        assert_eq!(have, HashSet::from([make_id(1)]));
        assert_eq!(need, HashSet::from([make_id(2)]));
    }

    #[test]
    fn asymmetric_empty_initiator_and_large_responder_respects_small_frame_budget() {
        let responder_items: Vec<_> = (0u64..350)
            .map(|i| NegentropyItem::new(1_700_000_000 + i, make_id(i)))
            .collect();
        let expected_need: HashSet<_> = responder_items.iter().map(|i| i.id).collect();
        let (have, need, rounds, _) = run_pair(Vec::new(), responder_items, 2_048);
        assert!(have.is_empty());
        assert_eq!(need, expected_need);
        assert!(rounds <= 12);
    }

    #[test]
    fn asymmetric_large_initiator_and_empty_responder_converges_in_one_round() {
        let initiator_items: Vec<_> = (0u64..500)
            .map(|i| NegentropyItem::new(1_700_000_000 + i, make_id(i)))
            .collect();
        let expected_have: HashSet<_> = initiator_items.iter().map(|i| i.id).collect();
        let (have, need, rounds, wire_bytes) = run_pair(initiator_items, Vec::new(), 64 * 1024);
        assert_eq!(have, expected_have);
        assert!(need.is_empty());
        assert_eq!(rounds, 1);
        assert!(wire_bytes < 100);
    }

    #[test]
    fn identical_timestamps_tie_break_via_minimal_id_prefix_without_looping() {
        let mut a = Vec::new();
        let mut b = Vec::new();
        for i in 0u64..120 {
            let item = NegentropyItem::new(42, make_id(i));
            if i != 17 && i != 83 {
                a.push(item);
            }
            if i != 5 && i != 99 {
                b.push(item);
            }
        }
        let (have, need, rounds, _) = run_pair(a, b, 4_096);
        assert_eq!(have, HashSet::from([make_id(5), make_id(99)]));
        assert_eq!(need, HashSet::from([make_id(17), make_id(83)]));
        assert!(rounds <= 6);
    }

    #[test]
    fn wire_decoder_enforces_adr0085_trailing_bytes_and_dos_bounds() {
        assert_eq!(
            NegentropySession::new_initiator(NegentropyStorage::from_items(Vec::new()), 256)
                .unwrap_err(),
            NegentropyError::InvalidFrameBudget(256)
        );
        let valid = NegentropyMessage {
            ranges: vec![NegentropyRange {
                upper_bound: NegentropyBound::Infinity,
                mode: NegentropyRangeMode::Skip,
            }],
        };
        let mut encoded = encode_negentropy_message(&valid, 1024).expect("encode");
        assert_eq!(
            decode_negentropy_message(&encoded, 1024).expect("decode"),
            valid
        );

        encoded.push(0xAA);
        assert_eq!(
            decode_negentropy_message(&encoded, 1024),
            Err(NegentropyError::TrailingBytes(1))
        );

        let non_monotonic = NegentropyMessage {
            ranges: vec![
                NegentropyRange {
                    upper_bound: NegentropyBound::Finite {
                        timestamp: 20,
                        id_prefix: vec![0x02],
                    },
                    mode: NegentropyRangeMode::Skip,
                },
                NegentropyRange {
                    upper_bound: NegentropyBound::Finite {
                        timestamp: 10,
                        id_prefix: vec![0x03],
                    },
                    mode: NegentropyRangeMode::Skip,
                },
                NegentropyRange {
                    upper_bound: NegentropyBound::Infinity,
                    mode: NegentropyRangeMode::Skip,
                },
            ],
        };
        assert_eq!(
            encode_negentropy_message(&non_monotonic, 1024),
            Err(NegentropyError::NonMonotonicBounds)
        );

        let trailing_zero_prefix = NegentropyMessage {
            ranges: vec![
                NegentropyRange {
                    upper_bound: NegentropyBound::Finite {
                        timestamp: 10,
                        id_prefix: vec![0x01, 0x00],
                    },
                    mode: NegentropyRangeMode::Skip,
                },
                NegentropyRange {
                    upper_bound: NegentropyBound::Infinity,
                    mode: NegentropyRangeMode::Skip,
                },
            ],
        };
        assert_eq!(
            encode_negentropy_message(&trailing_zero_prefix, 1024),
            Err(NegentropyError::InvalidBoundPrefix)
        );

        let dup_id = make_id(7);
        let dup_msg = NegentropyMessage {
            ranges: vec![NegentropyRange {
                upper_bound: NegentropyBound::Infinity,
                mode: NegentropyRangeMode::IdList(vec![dup_id, dup_id]),
            }],
        };
        assert_eq!(
            encode_negentropy_message(&dup_msg, 1024),
            Err(NegentropyError::DuplicateIds)
        );
    }

    #[test]
    fn lifecycle_and_role_guards_reject_invalid_calls() {
        let mut init =
            NegentropySession::new_initiator(NegentropyStorage::from_items(Vec::new()), 1024)
                .expect("initiator");
        let skip = encode_negentropy_message(
            &NegentropyMessage {
                ranges: vec![NegentropyRange {
                    upper_bound: NegentropyBound::Infinity,
                    mode: NegentropyRangeMode::Skip,
                }],
            },
            1024,
        )
        .expect("encode");
        assert_eq!(
            init.reconcile(&skip),
            Err(NegentropyError::InvalidSessionState)
        );
        assert!(init.initiate().is_ok());
        assert_eq!(init.initiate(), Err(NegentropyError::InvalidSessionState));

        let mut resp =
            NegentropySession::new_responder(NegentropyStorage::from_items(Vec::new()), 1024)
                .expect("responder");
        assert_eq!(resp.initiate(), Err(NegentropyError::InvalidSessionState));
        let forged = NegentropyMessage {
            ranges: vec![NegentropyRange {
                upper_bound: NegentropyBound::Infinity,
                mode: NegentropyRangeMode::Resolved {
                    your_missing: vec![make_id(1)],
                    my_missing: Vec::new(),
                },
            }],
        };
        let wire = encode_negentropy_message(&forged, 1024).expect("encode");
        assert_eq!(resp.reconcile(&wire), Err(NegentropyError::UnexpectedMode));
    }
}
