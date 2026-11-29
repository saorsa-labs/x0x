//! Negentropy `O(d log N)` range-based set reconciliation for Wave 4 (`#2188`, P6).
//!
//! Replaces full-snapshot state exchanges (`O(N)`) with logarithmic range
//! fingerprint bisection using BLAKE3 over modulo-`2^256` additive ID
//! accumulators. Identical sets converge in 1 RTT (~42 bytes on the wire);
//! sets of size `N` with `d` differences converge in `O(d log_16 N)` rounds.
//!
//! Framing obeys ADR 0085 exact-body-consumption: messages start with
//! `X0XNEG` + version byte `1` followed by a `postcard`-encoded body with zero
//! trailing bytes allowed, and strict DoS caps on wire length, range count,
//! prefix length, and ID counts.

use std::cmp::Ordering;
use std::collections::HashSet;

use serde::{Deserialize, Serialize};

/// Wire magic prefix for Negentropy reconciliation frames.
pub const NEGENTROPY_WIRE_PREFIX: &[u8] = b"X0XNEG";

/// Current Negentropy wire format version byte.
pub const NEGENTROPY_WIRE_VERSION: u8 = 1;

/// Hard upper bound on serialized Negentropy frame size (256 KiB).
pub const MAX_NEGENTROPY_WIRE_BYTES: usize = 256 * 1024;

/// Minimum allowed caller-configured frame budget (128 bytes).
pub const MIN_NEGENTROPY_FRAME_BYTES: usize = 128;

/// Hard cap on range entries in a single Negentropy message.
pub const MAX_NEGENTROPY_RANGES: usize = 1_024;

/// Hard cap on IDs inside a single `IdList` or `Resolved` range entry.
pub const MAX_NEGENTROPY_IDS_PER_RANGE: usize = 512;

/// Hard cap on total IDs across all range entries in one message.
pub const MAX_NEGENTROPY_TOTAL_IDS: usize = 4_096;

/// Maximum byte length of a finite bound's ID prefix (32 bytes).
pub const MAX_NEGENTROPY_PREFIX_LEN: usize = 32;

/// Branching factor when splitting a differing fingerprint range.
pub const NEGENTROPY_SPLIT_FACTOR: usize = 16;

/// Ranges with at most this many local items emit exact IDs instead of splitting.
pub const NEGENTROPY_ID_LIST_THRESHOLD: usize = 16;

const NEGENTROPY_FP_DOMAIN: &[u8] = b"x0x.negentropy.v1.fp";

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

    /// `initiate` called on a responder or more than once.
    #[error("negentropy session cannot initiate in current state")]
    InvalidSessionState,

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

    fn estimated_wire_bytes(&self) -> usize {
        match self {
            Self::Infinity => 1,
            Self::Finite { id_prefix, .. } => 1 + 10 + 1 + id_prefix.len(),
        }
    }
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
    fn estimated_wire_bytes(&self) -> usize {
        match self {
            Self::Skip => 1,
            Self::Fingerprint(_) => 1 + 16,
            Self::IdList(ids) => 1 + 2 + ids.len() * 32,
            Self::Resolved {
                your_missing,
                my_missing,
            } => 1 + 4 + (your_missing.len() + my_missing.len()) * 32,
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
    fn estimated_wire_bytes(&self) -> usize {
        self.upper_bound.estimated_wire_bytes() + self.mode.estimated_wire_bytes()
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
    /// Build a canonical sorted, deduplicated storage snapshot with `O(1)` range
    /// fingerprint prefix sums.
    #[must_use]
    pub fn from_items<I: IntoIterator<Item = NegentropyItem>>(iter: I) -> Self {
        let mut items: Vec<NegentropyItem> = iter.into_iter().collect();
        items.sort_unstable();
        items.dedup();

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
    /// Local IDs discovered in this step that the remote peer lacks.
    pub have_ids: Vec<[u8; 32]>,
    /// Remote IDs discovered in this step that the local storage lacks.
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
        })
    }

    /// Create an initiator session with default 64 KiB frame budget.
    pub fn new_initiator(
        storage: NegentropyStorage,
        max_frame_bytes: usize,
    ) -> Result<Self, NegentropyError> {
        Self::new(storage, NegentropyRole::Initiator, max_frame_bytes)
    }

    /// Create a responder session with default 64 KiB frame budget.
    pub fn new_responder(
        storage: NegentropyStorage,
        max_frame_bytes: usize,
    ) -> Result<Self, NegentropyError> {
        Self::new(storage, NegentropyRole::Responder, max_frame_bytes)
    }

    /// Produce the initial Negentropy wire message (initiator only).
    pub fn initiate(&mut self) -> Result<Vec<u8>, NegentropyError> {
        if self.role != NegentropyRole::Initiator || self.initiated {
            return Err(NegentropyError::InvalidSessionState);
        }
        self.initiated = true;
        let mode = if self.storage.len() <= NEGENTROPY_ID_LIST_THRESHOLD {
            let ids: Vec<[u8; 32]> = self.storage.items.iter().map(|i| i.id).collect();
            let candidate = NegentropyRangeMode::IdList(ids);
            if NEGENTROPY_WIRE_PREFIX.len() + 1 + 4 + candidate.estimated_wire_bytes()
                <= self.max_frame_bytes
            {
                candidate
            } else {
                NegentropyRangeMode::Fingerprint(
                    self.storage.range_fingerprint(0, self.storage.len()),
                )
            }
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
        let msg = decode_negentropy_message(incoming, self.max_frame_bytes)?;
        let mut have_ids = Vec::new();
        let mut need_ids = Vec::new();
        let mut out_ranges: Vec<NegentropyRange> = Vec::new();

        // Reserve header + slack for a terminating Infinity range so the encoded
        // frame stays within `max_frame_bytes`.
        let header_overhead = NEGENTROPY_WIRE_PREFIX.len() + 1 + 4;
        let tail_reserve = 24usize;
        let usable_budget = self
            .max_frame_bytes
            .saturating_sub(header_overhead + tail_reserve);
        let mut used_bytes = 0usize;
        let mut used_ids = 0usize;
        let mut lower_idx = 0usize;

        for (idx, range) in msg.ranges.iter().enumerate() {
            let upper_idx = self.storage.lower_bound(&range.upper_bound);
            let remaining_ranges_cap = MAX_NEGENTROPY_RANGES.saturating_sub(out_ranges.len() + 1);
            let is_last = idx + 1 == msg.ranges.len();

            if remaining_ranges_cap == 0 || used_bytes >= usable_budget {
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
                    push_skip(&mut out_ranges, range.upper_bound.clone(), &mut used_bytes);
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
                            need_ids.push(*id);
                        }
                    }
                    for id in my_missing {
                        if local_range_set.contains(id) {
                            have_ids.push(*id);
                        }
                    }
                    push_skip(&mut out_ranges, range.upper_bound.clone(), &mut used_bytes);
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
                            have_ids.extend_from_slice(&range_have);
                            need_ids.extend_from_slice(&range_need);
                            push_skip(&mut out_ranges, range.upper_bound.clone(), &mut used_bytes);
                        }
                        NegentropyRole::Responder => {
                            if range_have.is_empty() && range_need.is_empty() {
                                push_skip(
                                    &mut out_ranges,
                                    range.upper_bound.clone(),
                                    &mut used_bytes,
                                );
                            } else {
                                let total_diff = range_have.len() + range_need.len();
                                let full_resolved = NegentropyRange {
                                    upper_bound: range.upper_bound.clone(),
                                    mode: NegentropyRangeMode::Resolved {
                                        your_missing: range_have.clone(),
                                        my_missing: range_need.clone(),
                                    },
                                };
                                let est = full_resolved.estimated_wire_bytes();
                                if total_diff <= MAX_NEGENTROPY_IDS_PER_RANGE
                                    && used_ids + total_diff <= MAX_NEGENTROPY_TOTAL_IDS
                                    && used_bytes + est <= usable_budget
                                {
                                    have_ids.extend_from_slice(&range_have);
                                    need_ids.extend_from_slice(&range_need);
                                    used_bytes += est;
                                    used_ids += total_diff;
                                    out_ranges.push(full_resolved);
                                } else {
                                    let avail_bytes = usable_budget.saturating_sub(used_bytes);
                                    let max_by_bytes = avail_bytes.saturating_sub(64) / 32;
                                    let max_by_ids = MAX_NEGENTROPY_IDS_PER_RANGE
                                        .min(MAX_NEGENTROPY_TOTAL_IDS.saturating_sub(used_ids));
                                    let chunk_cap = max_by_bytes.min(max_by_ids);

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
                                            let chunk_est = chunk_resolved.estimated_wire_bytes();
                                            let tail_fp = self
                                                .storage
                                                .range_fingerprint(lower_idx + cut_rel, upper_idx);
                                            let tail_range = NegentropyRange {
                                                upper_bound: range.upper_bound.clone(),
                                                mode: NegentropyRangeMode::Fingerprint(tail_fp),
                                            };
                                            let tail_est = tail_range.estimated_wire_bytes();
                                            if used_bytes + chunk_est + tail_est <= usable_budget {
                                                have_ids.extend_from_slice(&chunk_have);
                                                need_ids.extend_from_slice(&range_need);
                                                used_ids += chunk_have.len() + range_need.len();
                                                used_bytes += chunk_est + tail_est;
                                                out_ranges.push(chunk_resolved);
                                                out_ranges.push(tail_range);
                                                lower_idx = upper_idx;
                                                continue;
                                            }
                                        }
                                    }

                                    let fp = self.storage.range_fingerprint(lower_idx, upper_idx);
                                    let fp_range = NegentropyRange {
                                        upper_bound: range.upper_bound.clone(),
                                        mode: NegentropyRangeMode::Fingerprint(fp),
                                    };
                                    used_bytes += fp_range.estimated_wire_bytes();
                                    out_ranges.push(fp_range);
                                }
                            }
                        }
                    }
                }
                NegentropyRangeMode::Fingerprint(peer_fp) => {
                    let local_fp = self.storage.range_fingerprint(lower_idx, upper_idx);
                    if local_fp == *peer_fp {
                        push_skip(&mut out_ranges, range.upper_bound.clone(), &mut used_bytes);
                    } else {
                        let count = upper_idx - lower_idx;
                        let ids_est = range.upper_bound.estimated_wire_bytes() + 3 + count * 32;
                        if count <= NEGENTROPY_ID_LIST_THRESHOLD
                            && used_ids + count <= MAX_NEGENTROPY_TOTAL_IDS
                            && used_bytes + ids_est <= usable_budget
                        {
                            let ids: Vec<[u8; 32]> = self.storage.items[lower_idx..upper_idx]
                                .iter()
                                .map(|i| i.id)
                                .collect();
                            used_ids += ids.len();
                            used_bytes += ids_est;
                            out_ranges.push(NegentropyRange {
                                upper_bound: range.upper_bound.clone(),
                                mode: NegentropyRangeMode::IdList(ids),
                            });
                        } else {
                            let max_buckets_by_bytes =
                                usable_budget.saturating_sub(used_bytes) / 36;
                            let max_buckets = NEGENTROPY_SPLIT_FACTOR
                                .min(count)
                                .min(remaining_ranges_cap)
                                .min(max_buckets_by_bytes.max(1));

                            if max_buckets <= 1 {
                                let fp_range = NegentropyRange {
                                    upper_bound: range.upper_bound.clone(),
                                    mode: NegentropyRangeMode::Fingerprint(local_fp),
                                };
                                used_bytes += fp_range.estimated_wire_bytes();
                                out_ranges.push(fp_range);
                            } else {
                                let base = count / max_buckets;
                                let extra = count % max_buckets;
                                let mut cursor = lower_idx;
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
                                    used_bytes += sub_range.estimated_wire_bytes();
                                    out_ranges.push(sub_range);
                                    cursor = next_cursor;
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

fn push_skip(
    out_ranges: &mut Vec<NegentropyRange>,
    upper_bound: NegentropyBound,
    used_bytes: &mut usize,
) {
    if let Some(last) = out_ranges.last_mut() {
        if matches!(last.mode, NegentropyRangeMode::Skip) {
            let old_est = last.estimated_wire_bytes();
            last.upper_bound = upper_bound;
            let new_est = last.estimated_wire_bytes();
            *used_bytes = used_bytes.saturating_sub(old_est) + new_est;
            return;
        }
    }
    let range = NegentropyRange {
        upper_bound,
        mode: NegentropyRangeMode::Skip,
    };
    *used_bytes += range.estimated_wire_bytes();
    out_ranges.push(range);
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
        let mut wire_bytes = 0usize;
        let mut rounds = 0usize;

        let mut msg = init.initiate().expect("initiate");
        loop {
            rounds += 1;
            assert!(
                rounds <= 64,
                "reconciliation did not converge within 64 rounds"
            );
            assert!(
                msg.len() <= max_frame_bytes,
                "initiator frame exceeded budget"
            );
            wire_bytes += msg.len();

            let resp_step = resp.reconcile(&msg).expect("responder reconcile");
            let reply = resp_step.next_message.expect("responder always replies");
            assert!(
                reply.len() <= max_frame_bytes,
                "responder frame exceeded budget"
            );
            wire_bytes += reply.len();

            let init_step = init.reconcile(&reply).expect("initiator reconcile");
            init_have.extend(init_step.have_ids);
            init_need.extend(init_step.need_ids);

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
    fn responder_rejects_resolved_mode_from_peer() {
        let mut resp =
            NegentropySession::new_responder(NegentropyStorage::from_items(Vec::new()), 1024)
                .expect("responder");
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
