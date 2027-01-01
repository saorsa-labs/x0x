//! Outbound upload cap with protected control classes (`[network] max_upload_mbps`).
//!
//! Enforces a byte-based upload cap (default `3.0` Mbps on Leaf nodes, off /
//! measure-only on Full nodes) across four traffic classes:
//! - [`UploadClass::NeverWait`]: membership, revocation carriers, and
//!   group-control commits. Never waits; still counted against the cap and
//!   tracked separately for the 60 s sustained control-fault detector.
//! - [`UploadClass::BriefWait`]: own direct messages and local publishes.
//!   Waits briefly (bounded) when the token bucket is depleted; never dropped.
//! - [`UploadClass::ForwardedGossip`]: forwarded gossip on non-protected
//!   topics. Degrades to announce-only (`LazyForward`) under cap pressure.
//! - [`UploadClass::HoldBack`]: presence beacons, file transfer chunks, and
//!   peer-relay forwards. Held back until tokens replenish; never dropped.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use saorsa_gossip_types::TopicId;
use serde::{Deserialize, Serialize};

use crate::gossip::ParticipationMode;

pub(crate) const SG_PRIORITY_HINT_MARKER: &[u8] = b"\xffSGPH\x01";
pub(crate) const SG_CONTROL_BATCH_MARKER: &[u8] = b"\xffSGCB\x01";
pub(crate) const SG_KEY_CACHE_V3_MARKER: &[u8] = b"\xffSGKC\x03";

pub(crate) fn strip_pubsub_priority_hint(frame: &[u8]) -> Option<&[u8]> {
    let Some(rest) = frame.strip_prefix(SG_PRIORITY_HINT_MARKER) else {
        return Some(frame);
    };
    let (&tag, inner) = rest.split_first()?;
    if !matches!(tag, 0 | 2) || inner.starts_with(SG_PRIORITY_HINT_MARKER) {
        return None;
    }
    Some(inner)
}

pub(crate) fn decode_pubsub_message_header(
    frame: &[u8],
) -> Option<saorsa_gossip_types::MessageHeader> {
    let without_hint = strip_pubsub_priority_hint(frame)?;
    if without_hint.starts_with(SG_CONTROL_BATCH_MARKER) {
        return None;
    }
    let header_bytes = without_hint
        .strip_prefix(SG_KEY_CACHE_V3_MARKER)
        .unwrap_or(without_hint);
    postcard::take_from_bytes::<saorsa_gossip_types::MessageHeader>(header_bytes)
        .ok()
        .map(|(header, _)| header)
}

/// Default upload cap on Leaf nodes, in megabits per second.
pub const DEFAULT_LEAF_MAX_UPLOAD_MBPS: f64 = 3.0;

/// Default shared per-site upload cap for Leaf daemons, in megabits per second.
pub const DEFAULT_SITE_MAX_UPLOAD_MBPS: f64 = 8.0;

/// Per-node floor when dividing [`DEFAULT_SITE_MAX_UPLOAD_MBPS`] across co-located peers.
pub const SITE_UPLOAD_FLOOR_MBPS: f64 = 1.0;

/// Minimum positive value for `[network] max_upload_mbps` (10 kbps) so a
/// single frame never wedges `HoldBack` for hours; `0.0` disables the cap.
pub const MIN_CONFIGURABLE_UPLOAD_MBPS: f64 = 0.01;

/// Upper sanity bound for `[network] max_upload_mbps` (100 Gbps) so byte-rate
/// conversion never overflows `u64`.
pub const MAX_CONFIGURABLE_UPLOAD_MBPS: f64 = 100_000.0;

/// Maximum local-publish payload-hash entries retained for per-class
/// gossip attribution at the transport edge.
const LOCAL_PUBLISH_CLASS_CAP: usize = 4096;

/// Retention window for local-publish payload-hash attribution (matches
/// saorsa-gossip's 60 s message-cache age so IWANT serves keep their class).
const LOCAL_PUBLISH_CLASS_TTL: Duration = Duration::from_secs(60);

/// Decimal megabits/sec to bytes/sec factor (`1 Mbps = 1_000_000 bits/s = 125_000 B/s`).
pub const BYTES_PER_MBPS: f64 = 125_000.0;

/// Unbroken duration (seconds) that never-wait classes alone must exceed the
/// cap before `/status` surfaces a fault.
pub const SUSTAINED_NEVER_WAIT_FAULT_SECS: u64 = 60;

/// Largest sample gap that continues a sustained fault run; longer gaps
/// restart the run so a stalled 1 s tick cannot manufacture a fault.
const MAX_SAMPLE_GAP_SECS: u64 = 5;

/// Rolling rate window reported in status snapshots, in seconds.
const RATE_WINDOW_SECS: u64 = 60;

/// Short sliding window (seconds) used by the fault detector so a steady
/// never-wait overrun trips at 60 s rather than waiting for a 60 s warmup.
const FAULT_RATE_WINDOW_SECS: u64 = 5;

/// Minimum token-bucket burst capacity so a single frame or file chunk can
/// make progress even under very small test caps.
const MIN_BURST_BYTES: u64 = 65_536;

/// Maximum per-send pacing delay for [`UploadClass::BriefWait`].
pub const BRIEF_WAIT_MAX: Duration = Duration::from_millis(250);

/// Maximum single sleep step while waiting in [`UploadClass::HoldBack`].
const HOLD_BACK_STEP_MAX: Duration = Duration::from_millis(500);

/// Fraction of bucket burst below which forwarded gossip degrades to announce-only.
const DEGRADE_ENTER_FRACTION: f64 = 0.25;

/// Fraction of bucket burst at or above which degraded forwarded gossip recovers.
const DEGRADE_EXIT_FRACTION: f64 = 0.50;

/// Maximum negative token debt (in burst multiples) accumulated by never-wait
/// traffic so a transient control burst debits lower classes without stalling
/// them indefinitely afterward.
const MAX_DEBT_BURST_MULTIPLIER: f64 = 2.0;

/// Outbound traffic class governed by `[network] max_upload_mbps`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UploadClass {
    /// Membership, revocation carriers, and group-control commits.
    /// Never waits; still counted against the cap.
    NeverWait,
    /// Own direct messages and own publishes. Waits briefly when depleted.
    #[default]
    BriefWait,
    /// Forwarded gossip on non-protected topics. Degrades to announce-only.
    ForwardedGossip,
    /// Presence beacons, file chunks, and relay forwards. Held back, never dropped.
    HoldBack,
}

impl UploadClass {
    #[must_use]
    pub(crate) const fn from_u8(raw: u8) -> Self {
        match raw {
            0 => Self::NeverWait,
            1 => Self::BriefWait,
            3 => Self::HoldBack,
            _ => Self::ForwardedGossip,
        }
    }
}

const CLASS_COUNT: usize = 4;

/// Validate an explicit `[network] max_upload_mbps` value.
///
/// # Errors
/// Returns a human-readable error if the value is non-finite, negative, or
/// exceeds [`MAX_CONFIGURABLE_UPLOAD_MBPS`].
pub fn validate_max_upload_mbps(explicit: Option<f64>) -> Result<(), String> {
    let Some(mbps) = explicit else {
        return Ok(());
    };
    if !mbps.is_finite() || mbps < 0.0 {
        return Err(format!(
            "config key `max_upload_mbps` under `[network]` must be a finite number >= 0.0 (got {mbps})"
        ));
    }
    if mbps > 0.0 && mbps < MIN_CONFIGURABLE_UPLOAD_MBPS {
        return Err(format!(
            "config key `max_upload_mbps` under `[network]` must be 0.0 (off) or >= {MIN_CONFIGURABLE_UPLOAD_MBPS} (got {mbps})"
        ));
    }
    if mbps > MAX_CONFIGURABLE_UPLOAD_MBPS {
        return Err(format!(
            "config key `max_upload_mbps` under `[network]` must be <= {MAX_CONFIGURABLE_UPLOAD_MBPS} (got {mbps})"
        ));
    }
    Ok(())
}

/// Validate an explicit `[network] site_max_upload_mbps` value.
///
/// # Errors
/// Returns a human-readable error if the value is non-finite, negative,
/// below [`MIN_CONFIGURABLE_UPLOAD_MBPS`], or exceeds
/// [`MAX_CONFIGURABLE_UPLOAD_MBPS`].
pub fn validate_site_max_upload_mbps(explicit: Option<f64>) -> Result<(), String> {
    let Some(mbps) = explicit else {
        return Ok(());
    };
    if !mbps.is_finite() || mbps < 0.0 {
        return Err(format!(
            "config key `site_max_upload_mbps` under `[network]` must be a finite number >= 0.0 (got {mbps})"
        ));
    }
    if mbps > 0.0 && mbps < MIN_CONFIGURABLE_UPLOAD_MBPS {
        return Err(format!(
            "config key `site_max_upload_mbps` under `[network]` must be 0.0 (off) or >= {MIN_CONFIGURABLE_UPLOAD_MBPS} (got {mbps})"
        ));
    }
    if mbps > MAX_CONFIGURABLE_UPLOAD_MBPS {
        return Err(format!(
            "config key `site_max_upload_mbps` under `[network]` must be <= {MAX_CONFIGURABLE_UPLOAD_MBPS} (got {mbps})"
        ));
    }
    Ok(())
}

/// Resolve `[network] site_max_upload_mbps`: `None` defaults to
/// [`DEFAULT_SITE_MAX_UPLOAD_MBPS`] (`8.0`), `Some(0.0)` disables (`None`),
/// and positive finite values pass through clamped to [`MAX_CONFIGURABLE_UPLOAD_MBPS`].
#[must_use]
pub fn resolve_site_max_upload_mbps(explicit: Option<f64>) -> Option<f64> {
    match explicit {
        None => Some(DEFAULT_SITE_MAX_UPLOAD_MBPS),
        Some(v) if v.is_finite() && v > 0.0 => Some(v.min(MAX_CONFIGURABLE_UPLOAD_MBPS)),
        Some(_) => None,
    }
}

/// Resolve the effective upload cap in Mbps for a daemon participation mode.
///
/// - `Some(0.0)` disables the cap (measure only) on any mode.
/// - `Some(v)` (`v > 0.0`) enforces `v` Mbps on any mode.
/// - `None` defaults to [`DEFAULT_LEAF_MAX_UPLOAD_MBPS`] (`3.0` Mbps) on Leaf
///   and `None` (off / measure only) on Full.
#[must_use]
pub fn resolve_max_upload_mbps(explicit: Option<f64>, mode: ParticipationMode) -> Option<f64> {
    match explicit {
        Some(v) if v.is_finite() && v > 0.0 => Some(v.min(MAX_CONFIGURABLE_UPLOAD_MBPS)),
        Some(_) => None,
        None => match mode {
            ParticipationMode::Leaf => Some(DEFAULT_LEAF_MAX_UPLOAD_MBPS),
            ParticipationMode::Full => None,
        },
    }
}

/// Convert a positive Mbps cap to bytes per second (at least 1 B/s).
#[must_use]
pub fn mbps_to_bytes_per_sec(mbps: f64) -> u64 {
    if !mbps.is_finite() || mbps <= 0.0 {
        return 0;
    }
    let clamped = mbps.min(MAX_CONFIGURABLE_UPLOAD_MBPS);
    ((clamped * BYTES_PER_MBPS).round() as u64).max(1)
}

/// Whether a gossip topic name carries protected never-wait control traffic
/// (revocation carriers or named-group control/commit metadata).
#[must_use]
pub fn is_never_wait_gossip_topic(topic_name: &str) -> bool {
    matches!(
        topic_name,
        crate::REVOCATION_TOPIC
            | crate::REVOCATION_V2_TOPIC
            | crate::REVOCATION_V3_TOPIC
            | crate::REVOCATION_V4_TOPIC
    ) || (topic_name.starts_with("x0x.group.") && topic_name.ends_with(".meta"))
}

/// Per-class transmitted byte totals.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadClassBytes {
    pub total: u64,
    pub never_wait: u64,
    pub brief_wait: u64,
    pub forwarded_gossip: u64,
    pub hold_back: u64,
}

impl UploadClassBytes {
    fn from_counts(counts: [u64; CLASS_COUNT]) -> Self {
        let [never_wait, brief_wait, forwarded_gossip, hold_back] = counts;
        Self {
            total: never_wait
                .saturating_add(brief_wait)
                .saturating_add(forwarded_gossip)
                .saturating_add(hold_back),
            never_wait,
            brief_wait,
            forwarded_gossip,
            hold_back,
        }
    }
}

/// Per-class outbound rates in bytes per second.
#[derive(Debug, Default, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct UploadClassRates {
    pub total: f64,
    pub never_wait: f64,
    pub brief_wait: f64,
    pub forwarded_gossip: f64,
    pub hold_back: f64,
}

impl UploadClassRates {
    fn from_totals(counts: [u64; CLASS_COUNT], secs: f64) -> Self {
        let rate = |bytes: u64| if secs > 0.0 { bytes as f64 / secs } else { 0.0 };
        let total = counts.iter().fold(0u64, |acc, &b| acc.saturating_add(b));
        Self {
            total: rate(total),
            never_wait: rate(counts[UploadClass::NeverWait as usize]),
            brief_wait: rate(counts[UploadClass::BriefWait as usize]),
            forwarded_gossip: rate(counts[UploadClass::ForwardedGossip as usize]),
            hold_back: rate(counts[UploadClass::HoldBack as usize]),
        }
    }
}

/// Fault surfaced on `GET /status` when never-wait control classes alone exceed
/// `max_upload_mbps` continuously for [`SUSTAINED_NEVER_WAIT_FAULT_SECS`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UploadCapFault {
    pub exceeded_for_secs: u64,
    pub threshold_secs: u64,
    pub cap_mbps: f64,
    pub cap_bytes_per_sec: u64,
    pub never_wait_bytes_per_sec: f64,
    pub never_wait_bytes_per_sec_60s: f64,
    pub message: String,
}

/// Snapshot of upload-cap state and per-class traffic metrics.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct UploadCapStatus {
    pub enabled: bool,
    pub max_upload_mbps: Option<f64>,
    pub cap_bytes_per_sec: u64,
    #[serde(default)]
    pub site_max_upload_mbps: Option<f64>,
    #[serde(default)]
    pub site_peer_count: usize,
    #[serde(default)]
    pub site_min_peers: usize,
    #[serde(default)]
    pub site_effective_peers: usize,
    #[serde(default)]
    pub site_cap_active: bool,
    pub forwarded_gossip_degraded: bool,
    pub sent_bytes: UploadClassBytes,
    pub rate_bytes_per_sec_60s: UploadClassRates,
    pub brief_wait_events: u64,
    pub brief_wait_ms_total: u64,
    pub forwarded_gossip_degraded_msgs: u64,
    pub hold_back_events: u64,
    pub hold_back_ms_total: u64,
    pub fault: Option<UploadCapFault>,
}

fn normalize_cap_params(max_upload_mbps: Option<f64>) -> (Option<f64>, Option<u64>, u64) {
    let effective_mbps = max_upload_mbps
        .filter(|v| v.is_finite() && *v > 0.0)
        .map(|v| v.min(MAX_CONFIGURABLE_UPLOAD_MBPS));
    let cap_bytes_per_sec = effective_mbps.map(mbps_to_bytes_per_sec);
    let burst_bytes = cap_bytes_per_sec.map_or(MIN_BURST_BYTES, |r| r.max(MIN_BURST_BYTES));
    (effective_mbps, cap_bytes_per_sec, burst_bytes)
}

/// Parameters applied atomically to [`UploadCap`] on each site-census tick.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SiteBudgetUpdate {
    pub effective_mbps: Option<f64>,
    pub site_max_upload_mbps: Option<f64>,
    pub site_max_explicit: bool,
    pub site_peer_count: usize,
    pub site_min_peers: usize,
    pub site_effective_peers: usize,
    pub site_cap_active: bool,
}

#[derive(Debug)]
struct BucketState {
    max_upload_mbps: Option<f64>,
    cap_bytes_per_sec: Option<u64>,
    burst_bytes: u64,
    tokens: f64,
    last_refill: Instant,
    degraded: bool,
    site_max_upload_mbps: Option<f64>,
    site_max_explicit: bool,
    site_peer_count: usize,
    site_min_peers: usize,
    site_effective_peers: usize,
    site_cap_active: bool,
}

impl BucketState {
    fn new(max_upload_mbps: Option<f64>, now: Instant) -> Self {
        let (effective_mbps, cap_bytes_per_sec, burst_bytes) =
            normalize_cap_params(max_upload_mbps);
        Self {
            max_upload_mbps: effective_mbps,
            cap_bytes_per_sec,
            burst_bytes,
            tokens: burst_bytes as f64,
            last_refill: now,
            degraded: false,
            site_max_upload_mbps: None,
            site_max_explicit: false,
            site_peer_count: 0,
            site_min_peers: 0,
            site_effective_peers: 0,
            site_cap_active: false,
        }
    }

    fn update_limits(&mut self, now: Instant, max_upload_mbps: Option<f64>) {
        if let Some(prev_rate) = self.cap_bytes_per_sec {
            self.refill(now, prev_rate, self.burst_bytes);
        } else {
            self.last_refill = now;
        }
        let (effective_mbps, cap_bytes_per_sec, burst_bytes) =
            normalize_cap_params(max_upload_mbps);
        let was_disabled = self.cap_bytes_per_sec.is_none();
        self.max_upload_mbps = effective_mbps;
        self.cap_bytes_per_sec = cap_bytes_per_sec;
        self.burst_bytes = burst_bytes;
        if cap_bytes_per_sec.is_none() {
            self.tokens = burst_bytes as f64;
            self.degraded = false;
        } else {
            if was_disabled {
                self.tokens = burst_bytes as f64;
            } else {
                let floor = -(burst_bytes as f64 * MAX_DEBT_BURST_MULTIPLIER);
                self.tokens = self.tokens.clamp(floor, burst_bytes as f64);
            }
            self.update_degraded(burst_bytes);
        }
    }

    fn refill(&mut self, now: Instant, rate_bytes_per_sec: u64, burst_bytes: u64) {
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        if elapsed > 0.0 {
            self.tokens =
                (self.tokens + elapsed * rate_bytes_per_sec as f64).min(burst_bytes as f64);
            self.last_refill = now;
        }
        self.update_degraded(burst_bytes);
    }

    fn debit(&mut self, bytes: u64, burst_bytes: u64) {
        let floor = -(burst_bytes as f64 * MAX_DEBT_BURST_MULTIPLIER);
        self.tokens = (self.tokens - bytes as f64).max(floor);
        self.update_degraded(burst_bytes);
    }

    fn refund(&mut self, bytes: u64, burst_bytes: u64) {
        self.tokens = (self.tokens + bytes as f64).min(burst_bytes as f64);
        self.update_degraded(burst_bytes);
    }

    fn update_degraded(&mut self, burst_bytes: u64) {
        let burst = burst_bytes as f64;
        if self.degraded {
            if self.tokens >= burst * DEGRADE_EXIT_FRACTION {
                self.degraded = false;
            }
        } else if self.tokens < burst * DEGRADE_ENTER_FRACTION {
            self.degraded = true;
        }
    }
}

#[derive(Debug, Default)]
struct RateTracker {
    previous: [u64; CLASS_COUNT],
    samples_60s: VecDeque<(Instant, [u64; CLASS_COUNT])>,
    never_wait_recent: VecDeque<(Instant, f64, u64)>,
    never_wait_exceeded_since: Option<Instant>,
    sampled_at: Option<Instant>,
    never_wait_recent_rate: f64,
    rates_60s: UploadClassRates,
}

impl RateTracker {
    fn sample(&mut self, now: Instant, totals: [u64; CLASS_COUNT], cap_bytes_per_sec: Option<u64>) {
        let mut delta = [0u64; CLASS_COUNT];
        for i in 0..CLASS_COUNT {
            delta[i] = totals[i].saturating_sub(self.previous[i]);
            self.previous[i] = totals[i];
        }

        let elapsed = self
            .sampled_at
            .map(|last| now.saturating_duration_since(last));
        let stalled = elapsed.is_some_and(|gap| gap > Duration::from_secs(MAX_SAMPLE_GAP_SECS));
        let dt_secs = elapsed.map_or(1.0, |gap| gap.as_secs_f64().max(0.001));
        self.sampled_at = Some(now);

        let window_60s = Duration::from_secs(RATE_WINDOW_SECS);
        self.samples_60s.push_back((now, delta));
        while self
            .samples_60s
            .front()
            .is_some_and(|(at, _)| now.saturating_duration_since(*at) >= window_60s)
        {
            self.samples_60s.pop_front();
        }
        let mut sum_60s = [0u64; CLASS_COUNT];
        for (_, row) in &self.samples_60s {
            for i in 0..CLASS_COUNT {
                sum_60s[i] = sum_60s[i].saturating_add(row[i]);
            }
        }
        self.rates_60s = UploadClassRates::from_totals(sum_60s, RATE_WINDOW_SECS as f64);

        let nw_delta = delta[UploadClass::NeverWait as usize];
        if stalled {
            self.never_wait_recent.clear();
        }
        let recent_window = Duration::from_secs(FAULT_RATE_WINDOW_SECS);
        self.never_wait_recent.push_back((now, dt_secs, nw_delta));
        while self
            .never_wait_recent
            .front()
            .is_some_and(|(at, _, _)| now.saturating_duration_since(*at) >= recent_window)
        {
            self.never_wait_recent.pop_front();
        }
        let (nw_sum, span_secs) = self
            .never_wait_recent
            .iter()
            .fold((0u64, 0.0f64), |(bytes, secs), (_, dt, b)| {
                (bytes.saturating_add(*b), secs + *dt)
            });
        self.never_wait_recent_rate = if span_secs > 0.0 {
            nw_sum as f64 / span_secs
        } else {
            0.0
        };

        let over = cap_bytes_per_sec
            .is_some_and(|cap| cap > 0 && self.never_wait_recent_rate > cap as f64);
        if over && stalled {
            self.never_wait_exceeded_since = Some(now);
        } else if over {
            self.never_wait_exceeded_since.get_or_insert(now);
        } else {
            self.never_wait_exceeded_since = None;
        }
    }

    fn fault(
        &self,
        max_upload_mbps: Option<f64>,
        cap_bytes_per_sec: u64,
    ) -> Option<UploadCapFault> {
        let cap_mbps = max_upload_mbps?;
        if cap_bytes_per_sec == 0 {
            return None;
        }
        let since = self.never_wait_exceeded_since?;
        let last = self.sampled_at?;
        let run = last.saturating_duration_since(since);
        if run < Duration::from_secs(SUSTAINED_NEVER_WAIT_FAULT_SECS) {
            return None;
        }
        let exceeded_for_secs = run.as_secs();
        let message = format!(
            "upload cap fault: protected never-wait control traffic (membership, revocation \
             carriers, group-control commits) alone has exceeded {:.2} Mbps for {} s \
             ({:.2} Mbps recent, {:.2} Mbps 60 s avg)",
            cap_mbps,
            exceeded_for_secs,
            self.never_wait_recent_rate * 8.0 / 1_000_000.0,
            self.rates_60s.never_wait * 8.0 / 1_000_000.0,
        );
        Some(UploadCapFault {
            exceeded_for_secs,
            threshold_secs: SUSTAINED_NEVER_WAIT_FAULT_SECS,
            cap_mbps,
            cap_bytes_per_sec,
            never_wait_bytes_per_sec: self.never_wait_recent_rate,
            never_wait_bytes_per_sec_60s: self.rates_60s.never_wait,
            message,
        })
    }
}

/// RAII token reservation returned by [`UploadCap::acquire`].
///
/// Refunds reserved tokens on drop if the caller fails or is cancelled before
/// calling [`Self::commit`].
#[must_use]
pub struct UploadReservation {
    cap: Arc<UploadCap>,
    class: UploadClass,
    reserved_bytes: u64,
    committed: bool,
}

impl UploadReservation {
    /// Finalize the reservation after `actual_bytes` were written to transport.
    pub fn commit(mut self, actual_bytes: u64) {
        self.committed = true;
        self.cap
            .commit_reservation(self.class, self.reserved_bytes, actual_bytes);
    }
}

impl Drop for UploadReservation {
    fn drop(&mut self) {
        if !self.committed && self.reserved_bytes > 0 {
            self.cap.refund_tokens(self.reserved_bytes);
        }
    }
}

#[derive(Debug, Default)]
struct LocalPublishClasses {
    entries: HashMap<[u8; 32], (UploadClass, Instant)>,
    order: VecDeque<([u8; 32], Instant)>,
}

impl LocalPublishClasses {
    fn insert(&mut self, payload_hash: [u8; 32], class: UploadClass, now: Instant) {
        self.prune_expired(now);
        while self.entries.len() >= LOCAL_PUBLISH_CLASS_CAP
            && !self.entries.contains_key(&payload_hash)
        {
            let Some((oldest_hash, oldest_at)) = self.order.pop_front() else {
                self.entries.clear();
                break;
            };
            if self
                .entries
                .get(&oldest_hash)
                .is_some_and(|(_, at)| *at == oldest_at)
            {
                self.entries.remove(&oldest_hash);
            }
        }
        self.entries.insert(payload_hash, (class, now));
        self.order.push_back((payload_hash, now));
        if self.order.len() > LOCAL_PUBLISH_CLASS_CAP.saturating_mul(2) {
            self.order
                .retain(|(hash, at)| self.entries.get(hash).is_some_and(|(_, cur)| cur == at));
        }
    }

    fn lookup(&self, payload_hash: &[u8; 32], now: Instant) -> Option<UploadClass> {
        self.entries.get(payload_hash).and_then(|(class, at)| {
            (now.saturating_duration_since(*at) < LOCAL_PUBLISH_CLASS_TTL).then_some(*class)
        })
    }

    fn prune_expired(&mut self, now: Instant) {
        while let Some((oldest_hash, oldest_at)) = self.order.front().copied() {
            if now.saturating_duration_since(oldest_at) < LOCAL_PUBLISH_CLASS_TTL {
                break;
            }
            self.order.pop_front();
            if self
                .entries
                .get(&oldest_hash)
                .is_some_and(|(_, at)| *at == oldest_at)
            {
                self.entries.remove(&oldest_hash);
            }
        }
    }
}

/// Shared upload-cap governor owned by [`crate::network::NetworkNode`].
#[derive(Debug)]
pub struct UploadCap {
    cap_bytes_per_sec_fast: AtomicU64,
    bucket: Mutex<BucketState>,
    degraded_flag: AtomicBool,
    sent_bytes: [AtomicU64; CLASS_COUNT],
    brief_wait_events: AtomicU64,
    brief_wait_ms_total: AtomicU64,
    forwarded_gossip_degraded_msgs: AtomicU64,
    hold_back_events: AtomicU64,
    hold_back_ms_total: AtomicU64,
    never_wait_topics: RwLock<HashSet<TopicId>>,
    group_metadata_topics: RwLock<HashSet<TopicId>>,
    local_publish_classes: Mutex<LocalPublishClasses>,
    tracker: Mutex<RateTracker>,
}

impl UploadCap {
    /// Build a governor for `max_upload_mbps` (`None` or `<= 0.0` = measure only).
    #[must_use]
    pub fn new(max_upload_mbps: Option<f64>) -> Arc<Self> {
        let bucket = BucketState::new(max_upload_mbps, Instant::now());
        let cap_fast = bucket.cap_bytes_per_sec.unwrap_or(0);

        let mut never_wait_topics = HashSet::new();
        for topic in [
            crate::REVOCATION_TOPIC,
            crate::REVOCATION_V2_TOPIC,
            crate::REVOCATION_V3_TOPIC,
            crate::REVOCATION_V4_TOPIC,
        ] {
            never_wait_topics.insert(TopicId::from_entity(topic.as_bytes()));
        }

        Arc::new(Self {
            cap_bytes_per_sec_fast: AtomicU64::new(cap_fast),
            bucket: Mutex::new(bucket),
            degraded_flag: AtomicBool::new(false),
            sent_bytes: std::array::from_fn(|_| AtomicU64::new(0)),
            brief_wait_events: AtomicU64::new(0),
            brief_wait_ms_total: AtomicU64::new(0),
            forwarded_gossip_degraded_msgs: AtomicU64::new(0),
            hold_back_events: AtomicU64::new(0),
            hold_back_ms_total: AtomicU64::new(0),
            never_wait_topics: RwLock::new(never_wait_topics),
            group_metadata_topics: RwLock::new(HashSet::new()),
            local_publish_classes: Mutex::new(LocalPublishClasses::default()),
            tracker: Mutex::new(RateTracker::default()),
        })
    }

    /// Measure-only governor (Full node default).
    #[must_use]
    pub fn measure_only() -> Arc<Self> {
        Self::new(None)
    }

    fn active_cap(&self) -> Option<u64> {
        match self.cap_bytes_per_sec_fast.load(Ordering::Acquire) {
            0 => None,
            v => Some(v),
        }
    }

    /// Live-update the effective upload cap in Mbps (`None` or `<= 0.0` = measure only).
    pub fn set_effective_mbps(&self, max_upload_mbps: Option<f64>) {
        let mut bucket = self
            .bucket
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        bucket.update_limits(Instant::now(), max_upload_mbps);
        self.degraded_flag.store(bucket.degraded, Ordering::Relaxed);
        self.cap_bytes_per_sec_fast
            .store(bucket.cap_bytes_per_sec.unwrap_or(0), Ordering::Release);
    }

    /// Atomically update the live effective cap together with per-site budget status fields.
    pub fn apply_site_budget(&self, update: SiteBudgetUpdate) {
        let mut bucket = self
            .bucket
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        bucket.update_limits(Instant::now(), update.effective_mbps);
        bucket.site_max_upload_mbps = update.site_max_upload_mbps;
        bucket.site_max_explicit = update.site_max_explicit;
        bucket.site_peer_count = update.site_peer_count;
        bucket.site_min_peers = update.site_min_peers;
        bucket.site_effective_peers = update.site_effective_peers;
        bucket.site_cap_active = update.site_cap_active;
        self.degraded_flag.store(bucket.degraded, Ordering::Relaxed);
        self.cap_bytes_per_sec_fast
            .store(bucket.cap_bytes_per_sec.unwrap_or(0), Ordering::Release);
    }

    /// Effective upload cap in bytes per second when `[network] site_max_upload_mbps`
    /// is explicitly configured to a positive value, used to clamp an already-active
    /// `ShedNormal` Leaf egress hard limit without altering default-path daemons.
    #[must_use]
    pub fn site_egress_clamp_bps(&self) -> Option<u64> {
        let bucket = self
            .bucket
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let clamp_active = bucket.site_max_explicit && bucket.site_max_upload_mbps.is_some();
        clamp_active.then_some(bucket.cap_bytes_per_sec).flatten()
    }

    /// Whether enforcement is active.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.active_cap().is_some()
    }

    /// Effective cap in bytes per second.
    #[must_use]
    pub fn cap_bytes_per_sec(&self) -> Option<u64> {
        self.active_cap()
    }

    /// Register a `TopicId` as a protected never-wait control topic.
    pub fn register_never_wait_topic(&self, topic_id: TopicId) {
        if self
            .never_wait_topics
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&topic_id)
        {
            return;
        }
        self.never_wait_topics
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(topic_id);
    }

    /// Replace the active set of registered group-control metadata topics so
    /// removed groups do not remain protected indefinitely.
    pub fn replace_group_metadata_topics(&self, topics: impl IntoIterator<Item = TopicId>) {
        let next: HashSet<TopicId> = topics.into_iter().collect();
        *self
            .group_metadata_topics
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = next;
    }

    /// Whether `topic_id` belongs to a protected never-wait control topic.
    #[must_use]
    pub fn is_never_wait_topic(&self, topic_id: &TopicId) -> bool {
        self.never_wait_topics
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(topic_id)
            || self
                .group_metadata_topics
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains(topic_id)
    }

    /// Record the [`UploadClass`] of a locally published gossip payload keyed
    /// by its BLAKE3 hash (`MessageHeader.payload_hash`) so transport-edge
    /// metering attributes gossip-path control commits, own publishes, and
    /// gossip-fallback file chunks to their true class rather than
    /// `ForwardedGossip`.
    pub fn record_local_publish_class(&self, payload_hash: [u8; 32], class: UploadClass) {
        self.record_local_publish_class_at(payload_hash, class, Instant::now());
    }

    fn record_local_publish_class_at(
        &self,
        payload_hash: [u8; 32],
        class: UploadClass,
        now: Instant,
    ) {
        self.local_publish_classes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(payload_hash, class, now);
    }

    /// Resolve the [`UploadClass`] of a gossip frame by its `payload_hash` if
    /// it was published locally within the 60 s retention window.
    #[must_use]
    pub fn lookup_local_publish_class(&self, payload_hash: &[u8; 32]) -> Option<UploadClass> {
        self.lookup_local_publish_class_at(payload_hash, Instant::now())
    }

    fn lookup_local_publish_class_at(
        &self,
        payload_hash: &[u8; 32],
        now: Instant,
    ) -> Option<UploadClass> {
        self.local_publish_classes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .lookup(payload_hash, now)
    }

    /// Classify an outbound PubSub wire frame (legacy, key-cache v3, or
    /// priority-hint prefixed) by inspecting its `MessageHeader`.
    #[must_use]
    pub fn classify_pubsub_frame(&self, frame: &[u8]) -> UploadClass {
        match decode_pubsub_message_header(frame) {
            Some(header) => self.classify_pubsub_header(&header),
            None => UploadClass::ForwardedGossip,
        }
    }

    /// Classify an outbound PubSub frame from its `MessageHeader`.
    #[must_use]
    pub fn classify_pubsub_header(
        &self,
        header: &saorsa_gossip_types::MessageHeader,
    ) -> UploadClass {
        if self.is_never_wait_topic(&header.topic) {
            return UploadClass::NeverWait;
        }
        if let Some(hash) = header.payload_hash.as_ref() {
            if let Some(class) = self.lookup_local_publish_class(hash) {
                return class;
            }
        }
        UploadClass::ForwardedGossip
    }

    /// Acquire upload permission for a single transport write of `bytes`.
    ///
    /// Must be called outside transport locks so awaiting never blocks shutdown.
    pub async fn acquire(self: &Arc<Self>, class: UploadClass, bytes: u64) -> UploadReservation {
        if self.active_cap().is_none() {
            return UploadReservation {
                cap: Arc::clone(self),
                class,
                reserved_bytes: 0,
                committed: false,
            };
        }

        match class {
            UploadClass::NeverWait | UploadClass::ForwardedGossip => UploadReservation {
                cap: Arc::clone(self),
                class,
                reserved_bytes: 0,
                committed: false,
            },
            UploadClass::BriefWait => {
                let wait = self.reserve_or_brief_wait_duration(bytes);
                if let Some(delay) = wait {
                    let wait_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX);
                    self.brief_wait_events.fetch_add(1, Ordering::Relaxed);
                    self.brief_wait_ms_total
                        .fetch_add(wait_ms, Ordering::Relaxed);
                    tokio::time::sleep(delay).await;
                    self.debit_tokens(bytes);
                }
                UploadReservation {
                    cap: Arc::clone(self),
                    class,
                    reserved_bytes: bytes,
                    committed: false,
                }
            }
            UploadClass::HoldBack => {
                let mut waited_any = false;
                let mut total_wait_ms = 0u64;
                loop {
                    match self.try_reserve_hold_back(bytes) {
                        None => break,
                        Some(step) => {
                            waited_any = true;
                            total_wait_ms = total_wait_ms.saturating_add(
                                u64::try_from(step.as_millis()).unwrap_or(u64::MAX),
                            );
                            tokio::time::sleep(step).await;
                        }
                    }
                }
                if waited_any {
                    self.hold_back_events.fetch_add(1, Ordering::Relaxed);
                    self.hold_back_ms_total
                        .fetch_add(total_wait_ms, Ordering::Relaxed);
                }
                UploadReservation {
                    cap: Arc::clone(self),
                    class,
                    reserved_bytes: bytes,
                    committed: false,
                }
            }
        }
    }

    /// Pace an own gossip publish without double-counting sent bytes (actual
    /// wire bytes are metered at the transport edge in `send_to_peer`).
    pub async fn pace_local_publish(&self, class: UploadClass, estimated_bytes: u64) {
        if self.active_cap().is_none() {
            return;
        }
        match class {
            UploadClass::NeverWait | UploadClass::ForwardedGossip => {}
            UploadClass::BriefWait => {
                let delay = self.peek_wait_duration(estimated_bytes, Some(BRIEF_WAIT_MAX));
                if let Some(delay) = delay {
                    let wait_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX);
                    self.brief_wait_events.fetch_add(1, Ordering::Relaxed);
                    self.brief_wait_ms_total
                        .fetch_add(wait_ms, Ordering::Relaxed);
                    tokio::time::sleep(delay).await;
                }
            }
            UploadClass::HoldBack => {
                let mut waited_any = false;
                let mut total_wait_ms = 0u64;
                while let Some(step) =
                    self.peek_wait_duration(estimated_bytes, Some(HOLD_BACK_STEP_MAX))
                {
                    waited_any = true;
                    total_wait_ms = total_wait_ms
                        .saturating_add(u64::try_from(step.as_millis()).unwrap_or(u64::MAX));
                    tokio::time::sleep(step).await;
                }
                if waited_any {
                    self.hold_back_events.fetch_add(1, Ordering::Relaxed);
                    self.hold_back_ms_total
                        .fetch_add(total_wait_ms, Ordering::Relaxed);
                }
            }
        }
    }

    /// Record actual bytes written for an unreserved class (`NeverWait` or
    /// `ForwardedGossip`), debiting the token bucket when enforced.
    pub fn record_sent(&self, class: UploadClass, bytes: u64) {
        if bytes == 0 {
            return;
        }
        self.sent_bytes[class as usize].fetch_add(bytes, Ordering::Relaxed);
        if self.active_cap().is_some() {
            self.debit_tokens(bytes);
        }
    }

    /// Whether forwarded gossip on non-protected topics should degrade to
    /// announce-only (`LazyForward`).
    #[must_use]
    pub fn should_degrade_forwarded_gossip(&self) -> bool {
        if self.active_cap().is_none() {
            return false;
        }
        let mut bucket = self
            .bucket
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(rate_bps) = bucket.cap_bytes_per_sec else {
            self.degraded_flag.store(false, Ordering::Relaxed);
            return false;
        };
        let burst = bucket.burst_bytes;
        bucket.refill(Instant::now(), rate_bps, burst);
        self.degraded_flag.store(bucket.degraded, Ordering::Relaxed);
        bucket.degraded
    }

    /// Count one forwarded gossip message degraded to announce-only by this cap.
    pub fn record_forwarded_gossip_degraded(&self) {
        self.forwarded_gossip_degraded_msgs
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Advance the 1 s rate and 60 s never-wait fault tracker.
    pub fn sample(&self, now: Instant) {
        let cap_bps = {
            let mut bucket = self
                .bucket
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(rate_bps) = bucket.cap_bytes_per_sec {
                let burst = bucket.burst_bytes;
                bucket.refill(now, rate_bps, burst);
                self.degraded_flag.store(bucket.degraded, Ordering::Relaxed);
            }
            bucket.cap_bytes_per_sec
        };
        let totals = self.load_totals();
        self.tracker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .sample(now, totals, cap_bps);
    }

    /// Current sustained never-wait control fault, if active.
    #[must_use]
    pub fn fault(&self) -> Option<UploadCapFault> {
        let (max_upload_mbps, cap_bps) = {
            let bucket = self
                .bucket
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (
                bucket.max_upload_mbps,
                bucket.cap_bytes_per_sec.unwrap_or(0),
            )
        };
        self.tracker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .fault(max_upload_mbps, cap_bps)
    }

    /// Read-only status snapshot for `GET /status` and `GET /diagnostics/gossip`.
    #[must_use]
    pub fn status(&self) -> UploadCapStatus {
        let totals = self.load_totals();
        let (
            max_upload_mbps,
            cap_bps,
            degraded,
            site_max_upload_mbps,
            site_peer_count,
            site_min_peers,
            site_effective_peers,
            site_cap_active,
        ) = {
            let mut bucket = self
                .bucket
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(rate_bps) = bucket.cap_bytes_per_sec {
                let burst = bucket.burst_bytes;
                bucket.refill(Instant::now(), rate_bps, burst);
                self.degraded_flag.store(bucket.degraded, Ordering::Relaxed);
            }
            (
                bucket.max_upload_mbps,
                bucket.cap_bytes_per_sec,
                bucket.degraded,
                bucket.site_max_upload_mbps,
                bucket.site_peer_count,
                bucket.site_min_peers,
                bucket.site_effective_peers,
                bucket.site_cap_active,
            )
        };
        let cap_bps_val = cap_bps.unwrap_or(0);
        let tracker = self
            .tracker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        UploadCapStatus {
            enabled: cap_bps.is_some(),
            max_upload_mbps,
            cap_bytes_per_sec: cap_bps_val,
            site_max_upload_mbps,
            site_peer_count,
            site_min_peers,
            site_effective_peers,
            site_cap_active,
            forwarded_gossip_degraded: degraded,
            sent_bytes: UploadClassBytes::from_counts(totals),
            rate_bytes_per_sec_60s: tracker.rates_60s,
            brief_wait_events: self.brief_wait_events.load(Ordering::Relaxed),
            brief_wait_ms_total: self.brief_wait_ms_total.load(Ordering::Relaxed),
            forwarded_gossip_degraded_msgs: self
                .forwarded_gossip_degraded_msgs
                .load(Ordering::Relaxed),
            hold_back_events: self.hold_back_events.load(Ordering::Relaxed),
            hold_back_ms_total: self.hold_back_ms_total.load(Ordering::Relaxed),
            fault: tracker.fault(max_upload_mbps, cap_bps_val),
        }
    }

    fn load_totals(&self) -> [u64; CLASS_COUNT] {
        std::array::from_fn(|i| self.sent_bytes[i].load(Ordering::Relaxed))
    }

    fn reserve_or_brief_wait_duration(&self, bytes: u64) -> Option<Duration> {
        let mut bucket = self
            .bucket
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let rate_bps = bucket.cap_bytes_per_sec?;
        let burst = bucket.burst_bytes;
        bucket.refill(Instant::now(), rate_bps, burst);
        let needed = (bytes as f64).min(burst as f64);
        if bucket.tokens >= needed {
            bucket.debit(bytes, burst);
            self.degraded_flag.store(bucket.degraded, Ordering::Relaxed);
            return None;
        }
        let deficit = (needed - bucket.tokens).max(1.0);
        let secs = (deficit / rate_bps as f64).min(BRIEF_WAIT_MAX.as_secs_f64());
        self.degraded_flag.store(bucket.degraded, Ordering::Relaxed);
        Some(Duration::from_secs_f64(secs).max(Duration::from_millis(1)))
    }

    fn try_reserve_hold_back(&self, bytes: u64) -> Option<Duration> {
        let mut bucket = self
            .bucket
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let rate_bps = bucket.cap_bytes_per_sec?;
        let burst = bucket.burst_bytes;
        bucket.refill(Instant::now(), rate_bps, burst);
        let needed = (bytes as f64).min(burst as f64);
        if bucket.tokens >= needed {
            bucket.debit(bytes, burst);
            self.degraded_flag.store(bucket.degraded, Ordering::Relaxed);
            return None;
        }
        let deficit = (needed - bucket.tokens).max(1.0);
        let secs = (deficit / rate_bps as f64).min(HOLD_BACK_STEP_MAX.as_secs_f64());
        self.degraded_flag.store(bucket.degraded, Ordering::Relaxed);
        Some(Duration::from_secs_f64(secs).max(Duration::from_millis(1)))
    }

    fn peek_wait_duration(&self, bytes: u64, max_wait: Option<Duration>) -> Option<Duration> {
        let mut bucket = self
            .bucket
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let rate_bps = bucket.cap_bytes_per_sec?;
        let burst = bucket.burst_bytes;
        bucket.refill(Instant::now(), rate_bps, burst);
        let needed = (bytes as f64).min(burst as f64);
        if bucket.tokens >= needed {
            self.degraded_flag.store(bucket.degraded, Ordering::Relaxed);
            return None;
        }
        let deficit = (needed - bucket.tokens).max(1.0);
        let raw_secs = deficit / rate_bps as f64;
        let secs = match max_wait {
            Some(cap) => raw_secs.min(cap.as_secs_f64()),
            None => raw_secs,
        };
        self.degraded_flag.store(bucket.degraded, Ordering::Relaxed);
        Some(Duration::from_secs_f64(secs).max(Duration::from_millis(1)))
    }

    fn debit_tokens(&self, bytes: u64) {
        let mut bucket = self
            .bucket
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(rate_bps) = bucket.cap_bytes_per_sec else {
            return;
        };
        let burst = bucket.burst_bytes;
        bucket.refill(Instant::now(), rate_bps, burst);
        bucket.debit(bytes, burst);
        self.degraded_flag.store(bucket.degraded, Ordering::Relaxed);
    }

    fn refund_tokens(&self, bytes: u64) {
        if self.active_cap().is_none() {
            return;
        }
        let mut bucket = self
            .bucket
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(rate_bps) = bucket.cap_bytes_per_sec else {
            return;
        };
        let burst = bucket.burst_bytes;
        bucket.refill(Instant::now(), rate_bps, burst);
        bucket.refund(bytes, burst);
        self.degraded_flag.store(bucket.degraded, Ordering::Relaxed);
    }

    fn commit_reservation(&self, class: UploadClass, reserved_bytes: u64, actual_bytes: u64) {
        if actual_bytes > 0 {
            self.sent_bytes[class as usize].fetch_add(actual_bytes, Ordering::Relaxed);
        }
        if self.active_cap().is_none() {
            return;
        }
        let mut bucket = self
            .bucket
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(rate_bps) = bucket.cap_bytes_per_sec else {
            return;
        };
        let burst = bucket.burst_bytes;
        bucket.refill(Instant::now(), rate_bps, burst);
        if actual_bytes > reserved_bytes {
            bucket.debit(actual_bytes - reserved_bytes, burst);
        } else if reserved_bytes > actual_bytes {
            bucket.refund(reserved_bytes - actual_bytes, burst);
        }
        self.degraded_flag.store(bucket.degraded, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolution_matches_participation_defaults_and_overrides() {
        assert_eq!(
            resolve_max_upload_mbps(None, ParticipationMode::Leaf),
            Some(3.0)
        );
        assert_eq!(resolve_max_upload_mbps(None, ParticipationMode::Full), None);
        assert_eq!(
            resolve_max_upload_mbps(Some(0.0), ParticipationMode::Leaf),
            None
        );
        assert_eq!(
            resolve_max_upload_mbps(Some(0.0), ParticipationMode::Full),
            None
        );
        assert_eq!(
            resolve_max_upload_mbps(Some(10.0), ParticipationMode::Leaf),
            Some(10.0)
        );
        assert_eq!(
            resolve_max_upload_mbps(Some(5.5), ParticipationMode::Full),
            Some(5.5)
        );
        assert_eq!(mbps_to_bytes_per_sec(3.0), 375_000);
    }

    #[test]
    fn validation_rejects_invalid_values() {
        assert!(validate_max_upload_mbps(None).is_ok());
        assert!(validate_max_upload_mbps(Some(0.0)).is_ok());
        assert!(validate_max_upload_mbps(Some(MIN_CONFIGURABLE_UPLOAD_MBPS)).is_ok());
        assert!(validate_max_upload_mbps(Some(3.0)).is_ok());
        assert!(validate_max_upload_mbps(Some(MAX_CONFIGURABLE_UPLOAD_MBPS)).is_ok());
        assert!(validate_max_upload_mbps(Some(0.0001)).is_err());
        assert!(validate_max_upload_mbps(Some(-0.1)).is_err());
        assert!(validate_max_upload_mbps(Some(f64::NAN)).is_err());
        assert!(validate_max_upload_mbps(Some(f64::INFINITY)).is_err());
        assert!(validate_max_upload_mbps(Some(f64::NEG_INFINITY)).is_err());
        assert!(validate_max_upload_mbps(Some(MAX_CONFIGURABLE_UPLOAD_MBPS + 1.0)).is_err());
    }

    #[test]
    fn local_publish_class_attribution_tracks_gossip_path_classes_and_expires() {
        let cap = UploadCap::new(Some(3.0));
        let t0 = Instant::now();
        let ctrl_hash = *blake3::hash(b"group-control-dm").as_bytes();
        let dm_hash = *blake3::hash(b"own-dm").as_bytes();
        let chunk_hash = *blake3::hash(b"file-chunk-fallback").as_bytes();
        let foreign_hash = *blake3::hash(b"relayed-from-peer").as_bytes();

        cap.record_local_publish_class_at(ctrl_hash, UploadClass::NeverWait, t0);
        cap.record_local_publish_class_at(dm_hash, UploadClass::BriefWait, t0);
        cap.record_local_publish_class_at(chunk_hash, UploadClass::HoldBack, t0);

        assert_eq!(
            cap.lookup_local_publish_class_at(&ctrl_hash, t0),
            Some(UploadClass::NeverWait)
        );
        assert_eq!(
            cap.lookup_local_publish_class_at(&dm_hash, t0),
            Some(UploadClass::BriefWait)
        );
        assert_eq!(
            cap.lookup_local_publish_class_at(&chunk_hash, t0),
            Some(UploadClass::HoldBack)
        );
        assert_eq!(cap.lookup_local_publish_class_at(&foreign_hash, t0), None);
        assert_eq!(
            cap.lookup_local_publish_class_at(&ctrl_hash, t0 + LOCAL_PUBLISH_CLASS_TTL),
            None
        );

        let inbox_topic = TopicId::from_entity(b"x0x/dm/v1/inbox/peer");
        let mut header = saorsa_gossip_types::MessageHeader::new(
            inbox_topic,
            saorsa_gossip_types::MessageKind::Eager,
            10,
        );
        header.payload_hash = Some(ctrl_hash);
        assert_eq!(cap.classify_pubsub_header(&header), UploadClass::NeverWait);
        header.payload_hash = Some(foreign_hash);
        assert_eq!(
            cap.classify_pubsub_header(&header),
            UploadClass::ForwardedGossip
        );
    }

    #[test]
    fn never_wait_topic_classification_covers_revocations_and_group_meta() {
        assert!(is_never_wait_gossip_topic(crate::REVOCATION_TOPIC));
        assert!(is_never_wait_gossip_topic(crate::REVOCATION_V2_TOPIC));
        assert!(is_never_wait_gossip_topic(crate::REVOCATION_V3_TOPIC));
        assert!(is_never_wait_gossip_topic(crate::REVOCATION_V4_TOPIC));
        assert!(is_never_wait_gossip_topic(
            "x0x.group.0123456789abcdef.meta"
        ));
        assert!(!is_never_wait_gossip_topic(
            "x0x.group.0123456789abcdef.chat"
        ));
        assert!(!is_never_wait_gossip_topic("x0x.group.cards.v1"));
        assert!(!is_never_wait_gossip_topic("x0x.presence.global"));
        assert!(!is_never_wait_gossip_topic("x0x.revocation.v1.extra"));
    }

    #[test]
    fn forwarded_gossip_degrades_with_hysteresis_and_never_on_measure_only() {
        let full = UploadCap::measure_only();
        full.record_sent(UploadClass::NeverWait, 10_000_000);
        assert!(!full.should_degrade_forwarded_gossip());

        let leaf = UploadCap::new(Some(3.0));
        assert!(!leaf.should_degrade_forwarded_gossip());

        leaf.record_sent(UploadClass::NeverWait, 300_000);
        assert!(leaf.should_degrade_forwarded_gossip());

        leaf.refund_tokens(56_250);
        assert!(leaf.should_degrade_forwarded_gossip());

        leaf.refund_tokens(100_000);
        assert!(!leaf.should_degrade_forwarded_gossip());
    }

    #[tokio::test]
    async fn never_wait_never_blocks_and_still_debits_cap() {
        let cap = UploadCap::new(Some(0.5));
        let start = Instant::now();
        for _ in 0..10 {
            let res = cap.acquire(UploadClass::NeverWait, 50_000).await;
            res.commit(50_000);
        }
        assert!(
            start.elapsed() < Duration::from_millis(50),
            "NeverWait must not wait even when deeply over cap"
        );
        assert!(
            cap.should_degrade_forwarded_gossip(),
            "NeverWait bytes must still debit the cap"
        );
        assert_eq!(cap.status().sent_bytes.never_wait, 500_000);
    }

    #[tokio::test]
    async fn brief_wait_bounds_delay_and_uncommitted_reservation_refunds() {
        let cap = UploadCap::new(Some(0.5));
        cap.record_sent(UploadClass::NeverWait, 200_000);

        let start = Instant::now();
        let res = cap.acquire(UploadClass::BriefWait, 4_000).await;
        let elapsed = start.elapsed();
        assert!(elapsed >= Duration::from_millis(10));
        assert!(elapsed <= BRIEF_WAIT_MAX + Duration::from_millis(150));
        drop(res);
        let status = cap.status();
        assert_eq!(status.sent_bytes.brief_wait, 0);
        assert_eq!(status.brief_wait_events, 1);
    }

    #[tokio::test]
    async fn hold_back_waits_for_refill_without_dropping() {
        let cap = UploadCap::new(Some(4.0));
        cap.record_sent(UploadClass::ForwardedGossip, 500_000);

        let start = Instant::now();
        let res = cap.acquire(UploadClass::HoldBack, 20_000).await;
        let elapsed = start.elapsed();
        res.commit(20_000);

        assert!(
            elapsed >= Duration::from_millis(25),
            "HoldBack should wait for tokens to refill, waited {elapsed:?}"
        );
        let status = cap.status();
        assert_eq!(status.sent_bytes.hold_back, 20_000);
        assert!(status.hold_back_events >= 1);
    }

    #[test]
    fn never_wait_fault_trips_at_60s_clears_under_cap_and_restarts_on_gap() {
        let cap = UploadCap::new(Some(3.0));
        let t0 = Instant::now();

        for sec in 0..=59 {
            cap.record_sent(UploadClass::NeverWait, 400_000);
            cap.sample(t0 + Duration::from_secs(sec));
        }
        assert!(cap.fault().is_none(), "must not fault before 60 s");

        cap.record_sent(UploadClass::NeverWait, 400_000);
        cap.sample(t0 + Duration::from_secs(60));
        let fault = cap.fault().expect("fault must fire at 60 s");
        assert_eq!(fault.exceeded_for_secs, 60);
        assert_eq!(fault.threshold_secs, 60);
        assert_eq!(fault.cap_bytes_per_sec, 375_000);
        assert!(fault.never_wait_bytes_per_sec > 375_000.0);

        cap.record_sent(UploadClass::NeverWait, 400_000);
        cap.sample(t0 + Duration::from_secs(70));
        assert!(cap.fault().is_none(), "gap > 5 s must restart fault run");

        for sec in 71..=77 {
            cap.sample(t0 + Duration::from_secs(sec));
        }
        assert!(cap.fault().is_none());
    }

    #[test]
    fn non_control_overrun_and_measure_only_never_trip_never_wait_fault() {
        let leaf = UploadCap::new(Some(3.0));
        let full = UploadCap::measure_only();
        let t0 = Instant::now();

        for sec in 0..=65 {
            leaf.record_sent(UploadClass::ForwardedGossip, 600_000);
            leaf.record_sent(UploadClass::HoldBack, 600_000);
            leaf.record_sent(UploadClass::NeverWait, 10_000);
            leaf.sample(t0 + Duration::from_secs(sec));

            full.record_sent(UploadClass::NeverWait, 1_000_000);
            full.sample(t0 + Duration::from_secs(sec));
        }

        assert!(leaf.fault().is_none());
        assert!(full.fault().is_none());
        assert!(full.status().sent_bytes.never_wait > 60_000_000);
    }

    #[test]
    fn decode_pubsub_message_header_handles_priority_hint_v3_and_control_batch() {
        let topic = TopicId::from_entity(b"x0x/dm/v1/inbox/peer");
        let mut header = saorsa_gossip_types::MessageHeader::new(
            topic,
            saorsa_gossip_types::MessageKind::Eager,
            10,
        );
        header.msg_id = [0x42; 32];
        let legacy = postcard::to_stdvec(&header).expect("header encodes");

        let mut v3 = SG_KEY_CACHE_V3_MARKER.to_vec();
        v3.extend_from_slice(&legacy);

        for tag in [0u8, 2u8] {
            let mut hinted_legacy = SG_PRIORITY_HINT_MARKER.to_vec();
            hinted_legacy.push(tag);
            hinted_legacy.extend_from_slice(&legacy);
            let decoded = decode_pubsub_message_header(&hinted_legacy).expect("hinted legacy");
            assert_eq!(decoded.topic, topic);
            assert_eq!(decoded.msg_id, [0x42; 32]);

            let mut hinted_v3 = SG_PRIORITY_HINT_MARKER.to_vec();
            hinted_v3.push(tag);
            hinted_v3.extend_from_slice(&v3);
            let decoded = decode_pubsub_message_header(&hinted_v3).expect("hinted v3");
            assert_eq!(decoded.topic, topic);
            assert_eq!(decoded.msg_id, [0x42; 32]);

            let mut hinted_batch = SG_PRIORITY_HINT_MARKER.to_vec();
            hinted_batch.push(tag);
            hinted_batch.extend_from_slice(SG_CONTROL_BATCH_MARKER);
            hinted_batch.extend_from_slice(&legacy);
            assert!(decode_pubsub_message_header(&hinted_batch).is_none());
        }

        let mut invalid_tag = SG_PRIORITY_HINT_MARKER.to_vec();
        invalid_tag.push(1);
        invalid_tag.extend_from_slice(&v3);
        assert!(decode_pubsub_message_header(&invalid_tag).is_none());

        assert!(decode_pubsub_message_header(SG_PRIORITY_HINT_MARKER).is_none());

        let mut nested = SG_PRIORITY_HINT_MARKER.to_vec();
        nested.push(2);
        nested.extend_from_slice(SG_PRIORITY_HINT_MARKER);
        nested.push(2);
        nested.extend_from_slice(&v3);
        assert!(decode_pubsub_message_header(&nested).is_none());

        let mut raw_batch = SG_CONTROL_BATCH_MARKER.to_vec();
        raw_batch.extend_from_slice(&legacy);
        assert!(decode_pubsub_message_header(&raw_batch).is_none());
    }

    #[test]
    fn site_max_upload_validation_and_resolution() {
        assert!(validate_site_max_upload_mbps(None).is_ok());
        assert!(validate_site_max_upload_mbps(Some(0.0)).is_ok());
        assert!(validate_site_max_upload_mbps(Some(MIN_CONFIGURABLE_UPLOAD_MBPS)).is_ok());
        assert!(validate_site_max_upload_mbps(Some(DEFAULT_SITE_MAX_UPLOAD_MBPS)).is_ok());
        assert!(validate_site_max_upload_mbps(Some(MAX_CONFIGURABLE_UPLOAD_MBPS)).is_ok());
        assert!(validate_site_max_upload_mbps(Some(0.0001)).is_err());
        assert!(validate_site_max_upload_mbps(Some(-1.0)).is_err());
        assert!(validate_site_max_upload_mbps(Some(f64::NAN)).is_err());
        assert!(validate_site_max_upload_mbps(Some(f64::INFINITY)).is_err());
        assert!(validate_site_max_upload_mbps(Some(MAX_CONFIGURABLE_UPLOAD_MBPS + 1.0)).is_err());

        assert_eq!(resolve_site_max_upload_mbps(None), Some(8.0));
        assert_eq!(resolve_site_max_upload_mbps(Some(0.0)), None);
        assert_eq!(resolve_site_max_upload_mbps(Some(6.0)), Some(6.0));
    }

    #[test]
    fn live_effective_mbps_and_site_budget_update_bucket_and_status() {
        let cap = UploadCap::new(Some(3.0));
        assert_eq!(cap.cap_bytes_per_sec(), Some(375_000));
        assert!(!cap.status().site_cap_active);
        assert_eq!(cap.status().site_peer_count, 0);
        assert_eq!(cap.site_egress_clamp_bps(), None);

        cap.apply_site_budget(SiteBudgetUpdate {
            effective_mbps: Some(8.0 / 3.0),
            site_max_upload_mbps: Some(8.0),
            site_max_explicit: false,
            site_peer_count: 3,
            site_min_peers: 1,
            site_effective_peers: 3,
            site_cap_active: true,
        });
        let st = cap.status();
        assert!(st.enabled);
        assert_eq!(st.cap_bytes_per_sec, mbps_to_bytes_per_sec(8.0 / 3.0));
        assert_eq!(st.site_max_upload_mbps, Some(8.0));
        assert_eq!(st.site_peer_count, 3);
        assert_eq!(st.site_min_peers, 1);
        assert_eq!(st.site_effective_peers, 3);
        assert!(st.site_cap_active);
        assert_eq!(cap.site_egress_clamp_bps(), None);

        // Explicitly disabling site_max (0.0 -> None) never activates the egress clamp.
        cap.apply_site_budget(SiteBudgetUpdate {
            effective_mbps: Some(3.0),
            site_max_upload_mbps: None,
            site_max_explicit: true,
            site_peer_count: 3,
            site_min_peers: 1,
            site_effective_peers: 3,
            site_cap_active: false,
        });
        assert_eq!(cap.site_egress_clamp_bps(), None);

        // Explicit site_max keeps site_peer_count as raw census while site_effective_peers
        // reflects max(census, site_min_peers), and clamps egress even at N=1.
        cap.apply_site_budget(SiteBudgetUpdate {
            effective_mbps: Some(2.0),
            site_max_upload_mbps: Some(2.0),
            site_max_explicit: true,
            site_peer_count: 1,
            site_min_peers: 2,
            site_effective_peers: 2,
            site_cap_active: false,
        });
        let st_explicit = cap.status();
        assert_eq!(st_explicit.site_peer_count, 1);
        assert_eq!(st_explicit.site_min_peers, 2);
        assert_eq!(st_explicit.site_effective_peers, 2);
        assert_eq!(cap.site_egress_clamp_bps(), Some(250_000));

        // Legacy UploadCapStatus JSON without the additive fields deserializes cleanly.
        let legacy_json = serde_json::json!({
            "enabled": true,
            "max_upload_mbps": 2.0,
            "cap_bytes_per_sec": 250000,
            "site_max_upload_mbps": 8.0,
            "site_peer_count": 2,
            "site_cap_active": false,
            "forwarded_gossip_degraded": false,
            "sent_bytes": {"total": 0, "never_wait": 0, "brief_wait": 0, "forwarded_gossip": 0, "hold_back": 0},
            "rate_bytes_per_sec_60s": {"total": 0.0, "never_wait": 0.0, "brief_wait": 0.0, "forwarded_gossip": 0.0, "hold_back": 0.0},
            "brief_wait_events": 0,
            "brief_wait_ms_total": 0,
            "forwarded_gossip_degraded_msgs": 0,
            "hold_back_events": 0,
            "hold_back_ms_total": 0,
            "fault": null
        });
        let decoded: UploadCapStatus =
            serde_json::from_value(legacy_json).expect("legacy UploadCapStatus deserializes");
        assert_eq!(decoded.site_peer_count, 2);
        assert_eq!(decoded.site_min_peers, 0);
        assert_eq!(decoded.site_effective_peers, 0);

        cap.set_effective_mbps(Some(1.0));
        assert_eq!(cap.cap_bytes_per_sec(), Some(125_000));

        cap.set_effective_mbps(None);
        assert!(!cap.is_enabled());
        assert_eq!(cap.cap_bytes_per_sec(), None);
        assert_eq!(cap.site_egress_clamp_bps(), None);
        assert!(!cap.should_degrade_forwarded_gossip());
    }
}
