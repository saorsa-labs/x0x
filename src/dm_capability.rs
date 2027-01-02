//! Mesh-wide DM-capability advertisement — so senders can discover which
//! peers support the gossip DM inbox path without needing an explicit
//! `AgentCard` exchange.
//!
//! This is complementary to the `AgentCard.dm_capabilities` field:
//! - AgentCards are the authoritative record (signed+authenticated when
//!   exchanged via invite links / card imports).
//! - The capability advert is the mesh-wide "I'm here and I support v1"
//!   broadcast that VPS bootstrap nodes and other mesh members use to
//!   discover each other's DM support without ever exchanging cards.
//!
//! Design trade-offs:
//! - Advert is signed by the sender's ML-DSA-65 agent key so receivers
//!   verify authenticity before caching.
//! - Cached entries have a TTL (15 minutes) so stale adverts don't
//!   persist forever; senders republish every 5 minutes during normal
//!   operation.
//! - This is NOT a presence system — it's strictly capability discovery.
//!   Presence + liveness continue to be handled by
//!   `saorsa-gossip-presence`.

use crate::dm::DmCapabilities;
use crate::identity::{AgentId, MachineId};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Well-known gossip topic for capability adverts. Every x0x 0.18+ agent
/// subscribes on mesh join.
pub const DM_CAPABILITY_TOPIC: &str = "x0x/caps/v1";

/// Side-channel on which a strict (ADR 0030) sender asks one specific peer to
/// republish its signed capability advert.
///
/// Adverts normally refresh only every five minutes, which is far longer than
/// a product send can wait. Requests travel in authenticated pub/sub
/// envelopes and responders still build and sign a fresh advert, so this
/// channel grants no capability and cannot weaken the advert's
/// AgentId + MachineId binding.
pub const DM_CAPABILITY_TARGETED_REQUEST_TOPIC: &str = "x0x/caps/v1/request/targeted-v2";

/// Dedicated response topic for a targeted refresh. The steady advert topic is
/// Bulk anti-entropy traffic; a strict send has only a short convergence
/// window, so its request and signed response use their own Critical control
/// topics rather than being cooled behind the fleet-wide advert stream.
pub const DM_CAPABILITY_TARGETED_RESPONSE_TOPIC: &str = "x0x/caps/v1/response/targeted-v2";

/// Topic carrying the signed `digest_support` extension (#448).
///
/// The steady advert topic is frozen to the v1 wire shape so v0.40.4
/// peers keep decoding and verifying new daemons' adverts; the true
/// digest bit cannot ride those bytes (positional postcard — one extra
/// byte makes the whole advert undecodable for an old peer). New peers
/// additionally subscribe here and merge the bit into the cached
/// capability. Old peers never subscribe, exactly the X0A3/X0A4
/// topic-versioning pattern.
pub const DM_CAPABILITY_DIGEST_TOPIC: &str = "x0x/caps/v2/digest";

/// Domain-separation prefix for the digest-extension signature bytes.
/// Distinct from [`ADVERT_SIGN_DOMAIN`] so an extension can never be
/// reinterpreted as (or spliced into) an advert.
const DIGEST_EXTENSION_SIGN_DOMAIN: &[u8] = b"x0x-caps-digest-v1";

/// Wire version of the digest extension record.
pub const DIGEST_EXTENSION_PROTOCOL_VERSION: u16 = 1;

/// Domain-separation prefix for the advert signature bytes.
const ADVERT_SIGN_DOMAIN: &[u8] = b"x0x-caps-v1";

/// Cadence at which agents republish their advert. Kept in step with
/// `IDENTITY_HEARTBEAT_INTERVAL_SECS` (10 min): idle-network broadcast cost
/// scales linearly with cadence, and the 900 s cache TTL still tolerates a
/// missed window only for sub-TTL intervals, so this must stay < 900 s.
pub const ADVERT_PUBLISH_INTERVAL_SECS: u64 = 600;

/// How long a cached advert remains usable before it's considered stale.
/// Must be > `ADVERT_PUBLISH_INTERVAL_SECS` so that a single missed
/// publish window doesn't evict the cache entry.
pub const ADVERT_CACHE_TTL_SECS: u64 = 900;

/// #1158 (David's ruling A, 20 Oct 2026): how long an obligation-carrying
/// typed send waits for a current verified advert before its hold is
/// reported as `recipient_capability_unavailable`. One advert period.
pub const OBLIGATION_CAPABILITY_WAIT_SECS: u64 = ADVERT_PUBLISH_INTERVAL_SECS;

/// Bound on recipients with a running obligation wait (memory only).
const MAX_OBLIGATION_WAITS: usize = 1024;

/// Buffered advert-arrival signals for obligation workers. A worker that
/// lags only loses a prompt retry; its normal backoff still retries.
const OBLIGATION_ADVERT_SIGNAL_CAPACITY: usize = 256;

/// Maximum tolerated sender clock lead for signed capability state. An advert
/// dated further ahead than this is rejected rather than cached, so a skewed
/// or hostile clock cannot mint an entry that outlives the local TTL.
pub const MAX_CAPABILITY_FUTURE_SKEW_SECS: u64 = 300;

fn timestamp_is_fresh_for_ttl(created_at_unix_ms: u64, now_unix_ms: u64, ttl_ms: u64) -> bool {
    let skew_ms = MAX_CAPABILITY_FUTURE_SKEW_SECS.saturating_mul(1_000);
    ttl_ms > 0
        && created_at_unix_ms <= now_unix_ms.saturating_add(skew_ms)
        && now_unix_ms.saturating_sub(created_at_unix_ms) < ttl_ms
}

/// A cached digest extension that is still within its TTL, if any.
fn fresh_digest_ext<'a>(
    exts: &'a HashMap<[u8; 32], CachedDigestExt>,
    agent_id: &[u8; 32],
    now: Instant,
) -> Option<&'a CachedDigestExt> {
    exts.get(agent_id).filter(|ext| now <= ext.expires_at)
}

/// Signed capability advertisement broadcast on the mesh-wide capability
/// topic.
///
/// Domain-separated signed bytes:
/// `ADVERT_SIGN_DOMAIN || agent_id || machine_id || created_at_unix_ms
///  || postcard(capabilities)`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityAdvert {
    /// Wire version. Bumped on breaking changes.
    pub protocol_version: u16,

    /// Advertising agent's id.
    pub agent_id: [u8; 32],

    /// Machine binding the ML-DSA-65 signature to a specific daemon
    /// process (so an agent_id can't advertise from two machines
    /// simultaneously — receivers can detect churn).
    pub machine_id: [u8; 32],

    /// Sender-local unix-ms at advert generation.
    pub created_at_unix_ms: u64,

    /// The advertised capabilities.
    pub capabilities: DmCapabilities,

    /// ML-DSA-65 signature over the domain-separated advert bytes.
    pub signature: Vec<u8>,
}

impl CapabilityAdvert {
    /// Build the canonical signed-bytes representation (what ML-DSA-65
    /// signs/verifies over).
    pub fn signed_bytes(&self) -> Result<Vec<u8>, postcard::Error> {
        let caps_bytes = postcard::to_stdvec(&self.capabilities)?;
        let mut out =
            Vec::with_capacity(ADVERT_SIGN_DOMAIN.len() + 2 + 32 + 32 + 8 + caps_bytes.len());
        out.extend_from_slice(ADVERT_SIGN_DOMAIN);
        out.extend_from_slice(&self.protocol_version.to_be_bytes());
        out.extend_from_slice(&self.agent_id);
        out.extend_from_slice(&self.machine_id);
        out.extend_from_slice(&self.created_at_unix_ms.to_be_bytes());
        out.extend_from_slice(&caps_bytes);
        Ok(out)
    }
}

/// Legacy (pre-#437) wire shape of the advert: the shared frozen
/// [`dm::DmCapabilitiesV1Wire`](crate::dm::DmCapabilitiesV1Wire) caps —
/// the exact five-field sequence old peers advertise (no
/// `digest_support`). Postcard is positional and the caps sit **inside**
/// the advert before `signature`, so a naive single-struct decode would
/// misparse the digest bit from the signature's length bytes; this mirror
/// preserves the old byte layout for the two-stage decode below — and,
/// since #448, is the shape `build_signed_advert` PUBLISHES, so a
/// v0.40.4 peer decodes and verifies a new daemon's advert unchanged.
#[derive(Debug, Serialize, Deserialize)]
struct CapabilityAdvertV1Wire {
    protocol_version: u16,
    agent_id: [u8; 32],
    machine_id: [u8; 32],
    created_at_unix_ms: u64,
    capabilities: crate::dm::DmCapabilitiesV1Wire,
    signature: Vec<u8>,
}

impl CapabilityAdvert {
    /// Exact evidence decoder, preserving the historical inline and frozen
    /// base layouts while refusing unrecognised or trailing extension bytes.
    pub(crate) fn decode_evidence(
        bytes: &[u8],
    ) -> Result<(Self, Option<RegistryTrailer>), postcard::Error> {
        if let Ok((base, tail)) = postcard::take_from_bytes::<CapabilityAdvertV1Wire>(bytes) {
            if tail.is_empty() || tail.starts_with(REGISTRY_TRAILER_MAGIC) {
                let advert = Self::from_postcard(&postcard::to_stdvec(&base)?)?;
                let trailer = if tail.is_empty() {
                    None
                } else {
                    RegistryTrailer::from_advert(bytes)?
                };
                return Ok((advert, trailer));
            }
        }
        let (advert, rest) = postcard::take_from_bytes::<Self>(bytes)?;
        if !rest.is_empty() {
            return Err(postcard::Error::DeserializeBadEncoding);
        }
        Ok((advert, None))
    }

    /// Two-stage postcard decode for the #437 `digest_support`
    /// transition: the v2 shape (caps may carry `digest_support`) first,
    /// then the byte-exact v1 legacy shape, lifted with
    /// `digest_support: false`. Signature verification works for both:
    /// `verify_advert_signature` re-serializes the decoded struct, and a
    /// false `digest_support` is omitted from serialization
    /// (`skip_serializing_if`), so a v1-decoded advert re-encodes
    /// byte-identically to what its signer signed.
    ///
    /// # Errors
    ///
    /// Returns the v2 decode error when the bytes parse as neither shape.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes::<Self>(bytes).or_else(|_| {
            postcard::from_bytes::<CapabilityAdvertV1Wire>(bytes).map(|v1| Self {
                protocol_version: v1.protocol_version,
                agent_id: v1.agent_id,
                machine_id: v1.machine_id,
                created_at_unix_ms: v1.created_at_unix_ms,
                capabilities: crate::dm::DmCapabilities {
                    max_protocol_version: v1.capabilities.max_protocol_version,
                    gossip_inbox: v1.capabilities.gossip_inbox,
                    kem_algorithm: v1.capabilities.kem_algorithm,
                    max_envelope_bytes: v1.capabilities.max_envelope_bytes,
                    kem_public_key: v1.capabilities.kem_public_key,
                    digest_support: false,
                    application_registry: Default::default(),
                },
                signature: v1.signature,
            })
        })
    }
}

/// Optional trailing field on a frozen capability advert (ADR 0093).
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct RegistryTrailer {
    pub registry: crate::dm::CapabilityRegistry,
    pub signature: Vec<u8>,
}

pub(crate) const REGISTRY_TRAILER_MAGIC: &[u8] = b"X0CR";

impl RegistryTrailer {
    /// Bind the registry to exactly this base announcement, including its
    /// agent, machine, timestamp and KEM material. Legacy signature stays intact.
    pub fn signed_bytes(&self, advert: &CapabilityAdvert) -> Result<Vec<u8>, postcard::Error> {
        let mut bytes = b"x0x-capability-registry-v1\0".to_vec();
        bytes.extend_from_slice(&advert.signed_bytes()?);
        bytes.extend_from_slice(&self.registry.version.to_be_bytes());
        bytes.extend_from_slice(&self.registry.bits.to_be_bytes());
        Ok(bytes)
    }

    pub fn from_advert(bytes: &[u8]) -> Result<Option<Self>, postcard::Error> {
        // Only the frozen base can carry this extension. Historical inline
        // digest adverts remain readable but carry no application bits.
        let Ok((_, tail)) = postcard::take_from_bytes::<CapabilityAdvertV1Wire>(bytes) else {
            return Ok(None);
        };
        let Some(tail) = tail.strip_prefix(REGISTRY_TRAILER_MAGIC) else {
            return Ok(None);
        };
        let (trailer, rest) = postcard::take_from_bytes(tail)?;
        if !rest.is_empty() {
            return Err(postcard::Error::DeserializeBadEncoding);
        }
        Ok(Some(trailer))
    }
}

/// Signed `digest_support` extension published on
/// [`DM_CAPABILITY_DIGEST_TOPIC`] (#448).
///
/// Carries exactly the one capability bit that cannot ride the frozen
/// v1-shaped advert. The SAME agent ML-DSA-65 key signs it, bound to the
/// SAME agent + machine as the base advert, so a receiver merges it only
/// into a cached binding whose machine matches. Domain-separated signed
/// bytes: `DIGEST_EXTENSION_SIGN_DOMAIN || protocol_version || agent_id
/// || machine_id || created_at_unix_ms || [digest byte]`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DigestSupportExtension {
    /// Wire version. Bumped on breaking changes.
    pub protocol_version: u16,
    /// Advertising agent's id (must equal the authenticated pubsub sender).
    pub agent_id: [u8; 32],
    /// Machine binding — must match the base advert's machine for a merge.
    pub machine_id: [u8; 32],
    /// Sender-local unix-ms at extension generation.
    pub created_at_unix_ms: u64,
    /// The advertised digest bit.
    pub digest_support: bool,
    /// ML-DSA-65 signature over the domain-separated extension bytes.
    pub signature: Vec<u8>,
}

impl DigestSupportExtension {
    /// Canonical signed-bytes representation (what ML-DSA-65 signs and a
    /// verifier recomputes). The trailing bool is exactly one postcard
    /// byte, so the encoding is unambiguous.
    pub fn signed_bytes(&self) -> Result<Vec<u8>, postcard::Error> {
        let mut out = Vec::with_capacity(DIGEST_EXTENSION_SIGN_DOMAIN.len() + 2 + 32 + 32 + 8 + 1);
        out.extend_from_slice(DIGEST_EXTENSION_SIGN_DOMAIN);
        out.extend_from_slice(&self.protocol_version.to_be_bytes());
        out.extend_from_slice(&self.agent_id);
        out.extend_from_slice(&self.machine_id);
        out.extend_from_slice(&self.created_at_unix_ms.to_be_bytes());
        out.push(u8::from(self.digest_support));
        Ok(out)
    }

    /// Two-stage-free postcard decode: exactly one wire shape exists.
    ///
    /// # Errors
    ///
    /// Returns the postcard error on malformed bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
    }
}

/// Initial negative-cache backoff after a strict requirement targeted
/// capability request receives no reply or times out (30 s).
pub(crate) const TARGETED_NEG_CACHE_INITIAL_BACKOFF: Duration = Duration::from_secs(30);

/// Maximum exponential backoff cap for repeated strict requirement targeted
/// capability request misses (15 min: 30s -> 1m -> 2m -> 4m -> 8m -> 15m).
pub(crate) const TARGETED_NEG_CACHE_MAX_BACKOFF: Duration = Duration::from_secs(15 * 60);

/// Initial negative-cache backoff for #1776 addressability refreshes (15 s).
/// Shorter than strict requirement backoff so Welcome fetches (115 s) and
/// join-result polls (120 s) still get bounded retries after a lost direct
/// answer (#504) or transient mesh hiccup.
pub(crate) const TARGETED_NEG_CACHE_ADDRESSABILITY_INITIAL_BACKOFF: Duration =
    Duration::from_secs(15);

/// Maximum exponential backoff cap for #1776 addressability refreshes (60 s:
/// 15s -> 30s -> 60s).
pub(crate) const TARGETED_NEG_CACHE_ADDRESSABILITY_MAX_BACKOFF: Duration = Duration::from_secs(60);

/// Maximum number of `(target, purpose)` entries tracked in the per-target
/// negative cache. When full, stale expired entries are swept first and then
/// the least-recently-used entry is evicted so memory stays strictly bounded.
pub(crate) const TARGETED_NEG_CACHE_MAX_ENTRIES: usize = 2048;

/// Purpose of a targeted capability refresh (#1776).
///
/// Mirrors `CapabilityRefreshPurpose`: a weaker addressability miss must never
/// suppress a strict durable-ACK or application-bit requirement refresh.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum TargetedRequestPurpose {
    /// Any gossip-usable binding is enough (Welcome fetch, join-result poll).
    Addressability,
    /// A durable-ACK (ADR 0030) or application-bit (ADR 0093) requirement.
    Requirement,
}

impl TargetedRequestPurpose {
    pub(crate) const fn initial_backoff(self) -> Duration {
        match self {
            Self::Addressability => TARGETED_NEG_CACHE_ADDRESSABILITY_INITIAL_BACKOFF,
            Self::Requirement => TARGETED_NEG_CACHE_INITIAL_BACKOFF,
        }
    }

    pub(crate) const fn max_backoff(self) -> Duration {
        match self {
            Self::Addressability => TARGETED_NEG_CACHE_ADDRESSABILITY_MAX_BACKOFF,
            Self::Requirement => TARGETED_NEG_CACHE_MAX_BACKOFF,
        }
    }
}

/// Exponential backoff duration for `purpose` and `consecutive_misses` (>= 1):
/// - `Requirement`: 30s -> 1m -> 2m -> 4m -> 8m -> 15m cap.
/// - `Addressability`: 15s -> 30s -> 60s cap.
#[must_use]
pub(crate) fn targeted_negative_backoff_for_misses(
    purpose: TargetedRequestPurpose,
    consecutive_misses: u32,
) -> Duration {
    let shift = consecutive_misses.saturating_sub(1).min(30);
    let multiplier = 1_u64 << shift;
    let secs = purpose
        .initial_backoff()
        .as_secs()
        .saturating_mul(multiplier)
        .min(purpose.max_backoff().as_secs());
    Duration::from_secs(secs)
}

/// Diagnostic snapshot of the per-target targeted-request negative cache.
#[cfg(test)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct TargetedRequestNegativeCacheStats {
    /// Outbound targeted-v2 broadcasts suppressed because the target is in its backoff window.
    pub(crate) neg_cache_hits: u64,
    /// No-reply / timeout outcomes recorded into the negative cache.
    pub(crate) misses_recorded: u64,
    /// Negative-cache entries cleared on verified capability response, direct connect, or recovery.
    pub(crate) clears: u64,
    /// Entries evicted to uphold the bounded cache capacity.
    pub(crate) evictions: u64,
    /// Current number of `(target, purpose)` entries tracked in the negative cache.
    pub(crate) active_entries: usize,
}

type NegativeCacheKey = ([u8; 32], TargetedRequestPurpose);

struct NegativeCacheEntry {
    consecutive_misses: u32,
    recorded_at: Instant,
    backoff_until: Instant,
    last_used_seq: u64,
}

struct TargetedRequestNegativeCacheInner {
    entries: HashMap<NegativeCacheKey, NegativeCacheEntry>,
    next_seq: u64,
}

/// Bounded LRU per-target, per-purpose negative cache with exponential backoff
/// for outbound `x0x/caps/v1/request/targeted-v2` broadcasts.
pub(crate) struct TargetedRequestNegativeCache {
    inner: Mutex<TargetedRequestNegativeCacheInner>,
    max_entries: usize,
    #[cfg(test)]
    origin: Instant,
    neg_cache_hits: AtomicU64,
    misses_recorded: AtomicU64,
    clears: AtomicU64,
    evictions: AtomicU64,
}

impl Default for TargetedRequestNegativeCache {
    fn default() -> Self {
        Self::new()
    }
}

impl TargetedRequestNegativeCache {
    /// Construct a negative cache with the default capacity
    /// ([`TARGETED_NEG_CACHE_MAX_ENTRIES`]).
    #[must_use]
    pub(crate) fn new() -> Self {
        Self::with_max_entries(TARGETED_NEG_CACHE_MAX_ENTRIES)
    }

    /// Construct a negative cache with an explicit entry cap (clamped to >= 1).
    #[must_use]
    pub(crate) fn with_max_entries(max_entries: usize) -> Self {
        Self {
            inner: Mutex::new(TargetedRequestNegativeCacheInner {
                entries: HashMap::new(),
                next_seq: 0,
            }),
            max_entries: max_entries.max(1),
            #[cfg(test)]
            origin: Instant::now(),
            neg_cache_hits: AtomicU64::new(0),
            misses_recorded: AtomicU64::new(0),
            clears: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
        }
    }

    /// Monotonic baseline captured at construction (for deterministic tests).
    #[cfg(test)]
    #[must_use]
    pub(crate) fn origin(&self) -> Instant {
        self.origin
    }

    /// Returns `Some(remaining)` and increments suppression counters when
    /// `(target, purpose)` is within its negative-cache backoff window at `now`.
    ///
    /// Preserves the #1776 `answered_by` asymmetry:
    /// - `Requirement` checks only `(target, Requirement)` so an addressability
    ///   miss never blocks a strict durable-ACK or application-bit refresh.
    /// - `Addressability` checks `(target, Addressability)` and also honours a
    ///   recent `(target, Requirement)` miss, capped at
    ///   [`TARGETED_NEG_CACHE_ADDRESSABILITY_MAX_BACKOFF`] from when that miss
    ///   was recorded so join/Welcome flows are never starved by a 15-minute
    ///   requirement backoff.
    pub(crate) fn check_suppressed_at(
        &self,
        target: &AgentId,
        purpose: TargetedRequestPurpose,
        now: Instant,
    ) -> Option<Duration> {
        let Ok(mut inner) = self.inner.lock() else {
            return None;
        };
        let target_bytes = *target.as_bytes();
        let own_key = (target_bytes, purpose);
        let mut winning: Option<(NegativeCacheKey, Duration)> =
            inner.entries.get(&own_key).and_then(|entry| {
                (now < entry.backoff_until)
                    .then(|| (own_key, entry.backoff_until.saturating_duration_since(now)))
            });

        if purpose == TargetedRequestPurpose::Addressability {
            let req_key = (target_bytes, TargetedRequestPurpose::Requirement);
            if let Some(req_entry) = inner.entries.get(&req_key) {
                let capped_until = req_entry
                    .recorded_at
                    .checked_add(TARGETED_NEG_CACHE_ADDRESSABILITY_MAX_BACKOFF)
                    .map_or(req_entry.backoff_until, |cap| {
                        cap.min(req_entry.backoff_until)
                    });
                if now < capped_until {
                    let rem = capped_until.saturating_duration_since(now);
                    if winning.is_none_or(|(_, cur)| rem > cur) {
                        winning = Some((req_key, rem));
                    }
                }
            }
        }

        if let Some((hit_key, remaining)) = winning {
            inner.next_seq = inner.next_seq.wrapping_add(1);
            let seq = inner.next_seq;
            if let Some(entry) = inner.entries.get_mut(&hit_key) {
                entry.last_used_seq = seq;
            }
            drop(inner);
            self.neg_cache_hits.fetch_add(1, Ordering::Relaxed);
            let global = crate::bandwidth_stats::stats();
            crate::bandwidth_stats::bump(&global.caps_targeted_neg_cache_hits);
            crate::bandwidth_stats::bump(&global.caps_targeted_backoff_skips);
            return Some(remaining);
        }
        None
    }

    /// Record a no-reply or timeout for `(target, purpose)` at `now`, escalating
    /// its exponential backoff up to `purpose.max_backoff()`. Stale entries that
    /// have been expired for at least `purpose.max_backoff()` decay back to the
    /// initial backoff instead of jumping straight to the cap.
    pub(crate) fn record_no_reply_at(
        &self,
        target: &AgentId,
        purpose: TargetedRequestPurpose,
        now: Instant,
    ) -> Duration {
        let Ok(mut inner) = self.inner.lock() else {
            return purpose.initial_backoff();
        };
        let key = (*target.as_bytes(), purpose);
        let mut evicted_count: u64 = 0;

        if !inner.entries.contains_key(&key) && inner.entries.len() >= self.max_entries {
            let before = inner.entries.len();
            inner.entries.retain(|(_, entry_purpose), entry| {
                now.saturating_duration_since(entry.backoff_until) < entry_purpose.max_backoff()
            });
            evicted_count = evicted_count.saturating_add((before - inner.entries.len()) as u64);

            while inner.entries.len() >= self.max_entries {
                let lru = inner
                    .entries
                    .iter()
                    .min_by_key(|(_, entry)| entry.last_used_seq)
                    .map(|(entry_key, _)| *entry_key);
                if let Some(oldest) = lru {
                    inner.entries.remove(&oldest);
                    evicted_count = evicted_count.saturating_add(1);
                } else {
                    break;
                }
            }
        }

        inner.next_seq = inner.next_seq.wrapping_add(1);
        let seq = inner.next_seq;
        let consecutive_misses = match inner.entries.get(&key) {
            Some(entry)
                if now.saturating_duration_since(entry.backoff_until) < purpose.max_backoff() =>
            {
                entry.consecutive_misses.saturating_add(1)
            }
            _ => 1,
        };
        let backoff = targeted_negative_backoff_for_misses(purpose, consecutive_misses);
        let backoff_until = now.checked_add(backoff).unwrap_or(now);
        inner.entries.insert(
            key,
            NegativeCacheEntry {
                consecutive_misses,
                recorded_at: now,
                backoff_until,
                last_used_seq: seq,
            },
        );
        drop(inner);

        self.misses_recorded.fetch_add(1, Ordering::Relaxed);
        let global = crate::bandwidth_stats::stats();
        crate::bandwidth_stats::bump(&global.caps_targeted_neg_cache_misses_recorded);
        if evicted_count > 0 {
            self.evictions.fetch_add(evicted_count, Ordering::Relaxed);
            global
                .caps_targeted_neg_cache_evictions
                .fetch_add(evicted_count, Ordering::Relaxed);
        }
        backoff
    }

    /// Clear all negative-cache entries (both purposes) for `target` immediately
    /// upon a verified capability response, verified digest extension, or direct
    /// transport connection to `target`.
    pub(crate) fn clear(&self, target: &AgentId) -> bool {
        let removed_count = self
            .inner
            .lock()
            .ok()
            .map(|mut inner| {
                let bytes = *target.as_bytes();
                let mut n = 0_u64;
                if inner
                    .entries
                    .remove(&(bytes, TargetedRequestPurpose::Addressability))
                    .is_some()
                {
                    n += 1;
                }
                if inner
                    .entries
                    .remove(&(bytes, TargetedRequestPurpose::Requirement))
                    .is_some()
                {
                    n += 1;
                }
                n
            })
            .unwrap_or(0);
        if removed_count > 0 {
            self.clears.fetch_add(removed_count, Ordering::Relaxed);
            crate::bandwidth_stats::stats()
                .caps_targeted_neg_cache_clears
                .fetch_add(removed_count, Ordering::Relaxed);
            true
        } else {
            false
        }
    }

    /// Clear all negative-cache entries after local network recovery.
    pub(crate) fn clear_all(&self) -> usize {
        let cleared = self
            .inner
            .lock()
            .ok()
            .map(|mut inner| {
                let n = inner.entries.len();
                inner.entries.clear();
                n
            })
            .unwrap_or(0);
        if cleared > 0 {
            let n = cleared as u64;
            self.clears.fetch_add(n, Ordering::Relaxed);
            crate::bandwidth_stats::stats()
                .caps_targeted_neg_cache_clears
                .fetch_add(n, Ordering::Relaxed);
        }
        cleared
    }

    /// Diagnostic counter and occupancy snapshot.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn stats(&self) -> TargetedRequestNegativeCacheStats {
        let active_entries = self
            .inner
            .lock()
            .map(|inner| inner.entries.len())
            .unwrap_or_default();
        TargetedRequestNegativeCacheStats {
            neg_cache_hits: self.neg_cache_hits.load(Ordering::Relaxed),
            misses_recorded: self.misses_recorded.load(Ordering::Relaxed),
            clears: self.clears.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
            active_entries,
        }
    }
}

/// In-memory cache of `AgentId → latest CapabilityAdvert`, with TTL
/// eviction.
/// Senders consult this cache before each `send_direct` call to determine
/// whether the recipient supports the gossip DM inbox path.
pub struct CapabilityStore {
    /// ADR 0089 verified source wire bodies, paired by the runtime worker.
    pub evidence_wire: std::sync::Arc<crate::peer_evidence::VerifiedWireCapture>,
    /// ADR 0089 runtime authority; never inserted into capability bits.
    pub evidence: std::sync::Arc<crate::peer_evidence::EvidenceRuntime>,
    inner: Mutex<CapabilityStoreInner>,
    ttl: Duration,
    /// Adverts and digest extensions the service skipped without an
    /// ML-DSA-65 verify because the store already held state at least as
    /// new (#674). Diagnostics-only; see
    /// [`Self::would_accept_advert`].
    prefiltered_stale_adverts: AtomicU64,
    /// #1158: a verified advert arrived for a recipient with a running
    /// obligation wait. Outbox workers subscribe and retry at once.
    obligation_adverts: tokio::sync::broadcast::Sender<AgentId>,
    /// #1109 S2: a fresh verified advert that supports durable delivery
    /// arrived. The direct-send outbox makes that recipient's held sends due.
    durable_adverts: tokio::sync::broadcast::Sender<AgentId>,
    /// #2135: the [`STICKY_REGISTRY_BITS`] each agent's verified adverts
    /// have shown, kept past the advert TTL.
    sticky: Mutex<StickyRegistry>,
    /// Bounded per-target negative cache + exponential backoff for outbound
    /// `x0x/caps/v1/request/targeted-v2` broadcasts.
    targeted_neg_cache: TargetedRequestNegativeCache,
}

/// #2135: the application-registry bits the store keeps for an agent after
/// its verified advert expires. A gate that must not fall back while a peer
/// is only offline or withholding its advert reads them through
/// [`CapabilityStore::registry_bit_ready`].
pub const STICKY_REGISTRY_BITS: u64 = crate::dm::CapabilityRegistry::REMOVAL_COMMIT_BINDING_V1;

/// #2135: one agent's sticky registry bits and the signed timestamp of the
/// verified advert that last set them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StickySeen {
    /// The [`STICKY_REGISTRY_BITS`] the agent's verified advert showed.
    pub bits: u64,
    /// The advert's own signed `created_at` (Unix ms). Only a verified
    /// advert signed later may drop the bits, so a replayed older advert
    /// never clears them.
    pub advert_created_at_unix_ms: u64,
}

/// #2135: the sticky record. It holds only agents in `scope`, the members
/// of this node's groups that the daemon sets
/// ([`CapabilityStore::set_sticky_scope`]), so adverts from the rest of the
/// mesh never add or push out a record. Its size is the local membership.
#[derive(Default)]
struct StickyRegistry {
    seen: HashMap<[u8; 32], StickySeen>,
    scope: std::collections::HashSet<[u8; 32]>,
    /// Bumped on every change, so a writer persists on change only.
    generation: u64,
}

impl StickyRegistry {
    fn shown(registry: crate::dm::CapabilityRegistry) -> u64 {
        if registry.version == 1 {
            registry.bits & STICKY_REGISTRY_BITS
        } else {
            0
        }
    }

    /// A verified advert of `agent` signed at `created_at` with `registry`.
    fn note(&mut self, agent: [u8; 32], registry: crate::dm::CapabilityRegistry, created_at: u64) {
        if !self.scope.contains(&agent) {
            return;
        }
        let shown = Self::shown(registry);
        match self.seen.get(&agent).copied() {
            Some(entry) if created_at <= entry.advert_created_at_unix_ms => {}
            Some(entry) if shown == entry.bits => {
                if let Some(stored) = self.seen.get_mut(&agent) {
                    stored.advert_created_at_unix_ms = created_at;
                }
            }
            Some(_) if shown == 0 => {
                // A newer verified advert without the bits: the agent runs a
                // binary that does not have them (a downgrade).
                self.seen.remove(&agent);
                self.generation += 1;
            }
            _ if shown == 0 => {}
            _ => {
                self.seen.insert(
                    agent,
                    StickySeen {
                        bits: shown,
                        advert_created_at_unix_ms: created_at,
                    },
                );
                self.generation += 1;
            }
        }
    }
}

/// One recipient's obligation wait (#1158). Memory only.
struct ObligationWait {
    /// When the first held send for this recipient was seen.
    since: Instant,
    /// The newest held send. A gap longer than the wait means no live
    /// obligation kept asking, so the next hold starts a new wait.
    last_checked: Instant,
}

#[derive(Default)]
struct CapabilityStoreInner {
    /// #1158: recipients with a held obligation and no current verified
    /// advert. A verified advert removes the entry.
    obligation_waits: HashMap<[u8; 32], ObligationWait>,
    adverts: HashMap<[u8; 32], CachedAdvert>,
    /// Signed digest extensions (#448), kept separately so the bit merges
    /// orthogonally to the base advert's ordering (a base advert and its
    /// extension carry different created_at stamps and arrive in either
    /// order).
    digest_exts: HashMap<[u8; 32], CachedDigestExt>,
    /// Monotonic sequence incremented on every accepted verified advert or
    /// digest extension with a real machine id, used to distinguish a peer
    /// that answered (even without a requested bit) from a peer that gave no
    /// reply at all.
    next_verified_seq: u64,
}

struct CachedDigestExt {
    machine_id: [u8; 32],
    digest_support: bool,
    expires_at: Instant,
    created_at_unix_ms: u64,
    verified_seq: u64,
}

struct CachedAdvert {
    // Order card KEM refreshes independently of the verified advert lifetime.
    card_created_at_unix_ms: Option<u64>,
    verified_advert: bool,
    capabilities: DmCapabilities,
    machine_id: [u8; 32],
    expires_at: Instant,
    created_at_unix_ms: u64,
    verified_seq: u64,
}

#[derive(Debug, Clone)]
pub(crate) enum CapabilityLookupStatus {
    Fresh(CapabilityBinding),
    Expired,
    Missing,
}

/// TTL-validated capability material together with the machine binding signed
/// into the same advert.
///
/// Strict (ADR 0030) sends pin the ACK waiter to this exact machine, so the
/// two must travel together — a capability without its machine cannot satisfy
/// the durable gate.
#[derive(Debug, Clone)]
pub struct CapabilityBinding {
    /// The advertised capabilities.
    pub capabilities: DmCapabilities,
    /// The machine that signed the advert carrying `capabilities`.
    pub machine_id: MachineId,
}

/// #1776: whether `binding` can carry a gossip-inbox DM — a real machine,
/// the gossip-inbox capability, and KEM material to seal to it. The
/// targeted capability refresh's no-requirement readiness check and the
/// Welcome fetch's addressability check share this one definition, so a
/// stale or partial binding (no gossip inbox, empty KEM key, zeroed
/// machine) satisfies neither.
#[must_use]
pub(crate) fn binding_is_gossip_usable(binding: &CapabilityBinding) -> bool {
    binding.machine_id.0 != [0; 32]
        && binding.capabilities.gossip_inbox
        && !binding.capabilities.kem_public_key.is_empty()
}

impl Default for CapabilityStore {
    fn default() -> Self {
        Self::new()
    }
}

impl CapabilityStore {
    /// Construct an empty store with the default TTL.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(CapabilityStoreInner::default()),
            ttl: Duration::from_secs(ADVERT_CACHE_TTL_SECS),
            prefiltered_stale_adverts: AtomicU64::new(0),
            obligation_adverts: tokio::sync::broadcast::channel(OBLIGATION_ADVERT_SIGNAL_CAPACITY)
                .0,
            durable_adverts: tokio::sync::broadcast::channel(OBLIGATION_ADVERT_SIGNAL_CAPACITY).0,
            evidence_wire: Default::default(),
            evidence: Default::default(),
            sticky: Mutex::new(StickyRegistry::default()),
            targeted_neg_cache: TargetedRequestNegativeCache::new(),
        }
    }

    /// Custom-TTL store (primarily for tests).
    #[must_use]
    pub fn with_ttl(ttl: Duration) -> Self {
        Self {
            inner: Mutex::new(CapabilityStoreInner::default()),
            ttl,
            prefiltered_stale_adverts: AtomicU64::new(0),
            obligation_adverts: tokio::sync::broadcast::channel(OBLIGATION_ADVERT_SIGNAL_CAPACITY)
                .0,
            durable_adverts: tokio::sync::broadcast::channel(OBLIGATION_ADVERT_SIGNAL_CAPACITY).0,
            evidence_wire: Default::default(),
            evidence: Default::default(),
            sticky: Mutex::new(StickyRegistry::default()),
            targeted_neg_cache: TargetedRequestNegativeCache::new(),
        }
    }

    /// Store with an explicit negative-cache capacity (primarily for tests).
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_negative_cache_max_entries(max_entries: usize) -> Self {
        Self {
            targeted_neg_cache: TargetedRequestNegativeCache::with_max_entries(max_entries),
            ..Self::new()
        }
    }

    /// Returns `Some(remaining)` when an outbound `targeted-v2` broadcast for
    /// `(target, purpose)` is suppressed by the per-target negative cache at `now`.
    pub(crate) fn check_targeted_request_suppressed_at(
        &self,
        target: &AgentId,
        purpose: TargetedRequestPurpose,
        now: Instant,
    ) -> Option<Duration> {
        self.targeted_neg_cache
            .check_suppressed_at(target, purpose, now)
    }

    /// Record a timed-out / unanswered `targeted-v2` request for
    /// `(target, purpose)` at `now`, returning the exponential backoff applied.
    pub(crate) fn record_targeted_request_no_reply_at(
        &self,
        target: &AgentId,
        purpose: TargetedRequestPurpose,
        now: Instant,
    ) -> Duration {
        self.targeted_neg_cache
            .record_no_reply_at(target, purpose, now)
    }

    /// Clear any negative-cache entry for `target` immediately (called when a
    /// verified capability response, digest extension, or direct transport
    /// connection arrives from `target`).
    pub(crate) fn clear_targeted_request_negative_cache(&self, target: &AgentId) -> bool {
        self.targeted_neg_cache.clear(target)
    }

    /// Clear all negative-cache entries after local network recovery.
    pub(crate) fn clear_all_targeted_request_negative_cache(&self) -> usize {
        self.targeted_neg_cache.clear_all()
    }

    /// Monotonic `(advert_seq, digest_ext_seq)` stamp of the newest verified
    /// capability records accepted for `agent_id`. Strictly increases whenever
    /// a fresh verified advert or digest extension with a non-zero machine id
    /// is accepted.
    pub(crate) fn verified_response_stamp(&self, agent_id: &AgentId) -> (u64, u64) {
        let Ok(inner) = self.inner.lock() else {
            return (0, 0);
        };
        let advert_seq = inner
            .adverts
            .get(agent_id.as_bytes())
            .filter(|entry| entry.verified_advert)
            .map_or(0, |entry| entry.verified_seq);
        let digest_seq = inner
            .digest_exts
            .get(agent_id.as_bytes())
            .map_or(0, |entry| entry.verified_seq);
        (advert_seq, digest_seq)
    }

    /// Diagnostic counters and occupancy of the targeted-request negative cache.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn targeted_request_negative_cache_stats(
        &self,
    ) -> TargetedRequestNegativeCacheStats {
        self.targeted_neg_cache.stats()
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn negative_cache_origin(&self) -> Instant {
        self.targeted_neg_cache.origin()
    }

    /// Look up a peer's capability. Returns `None` if unknown or expired.
    pub fn lookup(&self, agent_id: &AgentId) -> Option<DmCapabilities> {
        self.lookup_binding(agent_id)
            .map(|binding| binding.capabilities)
    }

    /// The compatibility gate for typed payloads (ADR 0093, #1158).
    ///
    /// - A current verified advert decides: the payload's bit is set
    ///   (`Ok`) or not (`RecipientUpgradeRequired`).
    /// - No current verified advert (unknown, expired or card-only state):
    ///   an obligation-carrying payload (a share grant, predecessor relay
    ///   or requester offer) is held with
    ///   `RecipientCapabilityPending`, and with
    ///   `RecipientCapabilityUnavailable` once
    ///   [`OBLIGATION_CAPABILITY_WAIT_SECS`] have passed since the first
    ///   hold. The rule of every other payload is
    ///   `CapabilityRegistry::without_advert`: a payload that
    ///   needs bit 30 or higher fails closed, and an ordinary DM is sent.
    ///
    /// A hold starts (or continues) this recipient's wait; a verified
    /// advert ends it and signals [`Self::subscribe_obligation_adverts`].
    pub fn require_payload_capability(
        &self,
        recipient: &AgentId,
        payload: &[u8],
    ) -> Result<(), crate::dm::DmError> {
        self.require_payload_capability_at(recipient, payload, Instant::now())
    }

    /// Whether `recipient` has a current, non-expired, cryptographically
    /// verified capability advert carrying `bit`.
    #[must_use]
    pub fn peer_has_verified_capability(&self, recipient: &AgentId, bit: u64) -> bool {
        let Ok(inner) = self.inner.lock() else {
            return false;
        };
        let now = Instant::now();
        inner
            .adverts
            .get(recipient.as_bytes())
            .is_some_and(|entry| {
                entry.verified_advert
                    && entry.machine_id != [0; 32]
                    && now <= entry.expires_at
                    && entry.capabilities.application_registry.supports(bit)
            })
    }

    /// [`Self::peer_has_verified_capability`], and `machine` signed that advert.
    pub(crate) fn machine_has_verified_capability(
        &self,
        recipient: &AgentId,
        machine: MachineId,
        bit: u64,
    ) -> bool {
        self.inner.lock().is_ok_and(|inner| {
            inner
                .adverts
                .get(recipient.as_bytes())
                .is_some_and(|entry| {
                    entry.verified_advert
                        && machine.0 != [0; 32]
                        && entry.machine_id == machine.0
                        && Instant::now() <= entry.expires_at
                        && entry.capabilities.application_registry.supports(bit)
                })
        })
    }

    /// [`Self::require_payload_capability`] at an explicit instant.
    pub(crate) fn require_payload_capability_at(
        &self,
        recipient: &AgentId,
        payload: &[u8],
        now: Instant,
    ) -> Result<(), crate::dm::DmError> {
        match crate::dm::CapabilityRegistry::required_for_payload(payload) {
            Some(required) => self.require_capability_at(recipient, required, now),
            None => Ok(()),
        }
    }

    fn require_capability_at(
        &self,
        recipient: &AgentId,
        required: (u64, &'static str),
        now: Instant,
    ) -> Result<(), crate::dm::DmError> {
        use crate::dm::{CapabilityRegistry, DmError, WithoutAdvert};
        let (bit, capability) = required;
        let rule = CapabilityRegistry::without_advert(bit);
        // A poisoned lock cannot track a wait, so it sends an obligation that
        // shipped before bits failed closed, and holds a newer one.
        let untracked = match rule {
            WithoutAdvert::Send => Ok(()),
            WithoutAdvert::HeldObligation if bit < CapabilityRegistry::FIRST_FAIL_CLOSED_BIT => {
                Ok(())
            }
            WithoutAdvert::HeldObligation | WithoutAdvert::Pending => {
                Err(DmError::RecipientCapabilityPending { capability })
            }
            WithoutAdvert::Unavailable => {
                Err(DmError::RecipientCapabilityUnavailable { capability })
            }
        };
        let Ok(mut inner) = self.inner.lock() else {
            return untracked;
        };
        if let Some(entry) = inner.adverts.get(recipient.as_bytes()) {
            if entry.verified_advert && entry.machine_id != [0; 32] && now <= entry.expires_at {
                return entry.capabilities.application_registry.require(required);
            }
        }
        if rule != WithoutAdvert::HeldObligation {
            return untracked;
        }
        let window = Duration::from_secs(OBLIGATION_CAPABILITY_WAIT_SECS);
        let key = *recipient.as_bytes();
        let waits = &mut inner.obligation_waits;
        if !waits.contains_key(&key) && waits.len() >= MAX_OBLIGATION_WAITS {
            waits.retain(|_, wait| now.saturating_duration_since(wait.last_checked) <= window);
            if waits.len() >= MAX_OBLIGATION_WAITS {
                let oldest = waits
                    .iter()
                    .min_by_key(|(_, wait)| wait.last_checked)
                    .map(|(agent, _)| *agent);
                if let Some(oldest) = oldest {
                    waits.remove(&oldest);
                }
            }
        }
        let wait = waits.entry(key).or_insert(ObligationWait {
            since: now,
            last_checked: now,
        });
        if now.saturating_duration_since(wait.last_checked) > window {
            wait.since = now;
        }
        wait.last_checked = now;
        if now.saturating_duration_since(wait.since) >= window {
            Err(DmError::RecipientCapabilityUnavailable { capability })
        } else {
            Err(DmError::RecipientCapabilityPending { capability })
        }
    }

    /// #1158: agents whose verified advert arrived while an obligation
    /// send to them was held. A worker that owns such obligations retries
    /// them when it receives the agent here. A lagged receiver loses only
    /// the prompt retry.
    #[must_use]
    pub fn subscribe_obligation_adverts(&self) -> tokio::sync::broadcast::Receiver<AgentId> {
        self.obligation_adverts.subscribe()
    }

    /// #1109 S2: agents whose fresh verified advert supports durable
    /// delivery (signalled on each fresh advert). The direct-send outbox
    /// retries that recipient's held sends at once. A lagged receiver loses
    /// only the prompt retry.
    #[must_use]
    pub fn subscribe_durable_adverts(&self) -> tokio::sync::broadcast::Receiver<AgentId> {
        self.durable_adverts.subscribe()
    }

    /// `Some(true)` only when this agent's current verified advert sets
    /// `bit`. `Some(false)` means that advert lacks the bit. `None` means
    /// there is no current verified advert (unknown, expired, or card-only).
    pub fn verified_registry_supports(&self, agent_id: &AgentId, bit: u64) -> Option<bool> {
        let Ok(inner) = self.inner.lock() else {
            return None;
        };
        let now = Instant::now();
        let entry = inner.adverts.get(agent_id.as_bytes())?;
        if !entry.verified_advert || entry.machine_id == [0; 32] || now > entry.expires_at {
            return None;
        }
        Some(entry.capabilities.application_registry.supports(bit))
    }

    /// The largest DM envelope this agent's current verified advert accepts.
    ///
    /// `None` when there is no current verified advert (unknown, expired or
    /// card-only), or when it was signed by a machine other than `machine`.
    #[must_use]
    pub fn verified_max_envelope_bytes(
        &self,
        agent_id: &AgentId,
        machine: Option<MachineId>,
    ) -> Option<usize> {
        let inner = self.inner.lock().ok()?;
        let entry = inner.adverts.get(agent_id.as_bytes())?;
        if !entry.verified_advert
            || entry.machine_id == [0; 32]
            || Instant::now() > entry.expires_at
            || machine.is_some_and(|machine| machine.0 != entry.machine_id)
        {
            return None;
        }
        Some(entry.capabilities.max_envelope_bytes)
    }

    /// #2135: whether `agent` takes `bit` (one of [`STICKY_REGISTRY_BITS`]):
    /// its current verified advert sets it, or, with no current advert or a
    /// replayed older one, the sticky record holds it. A newer verified
    /// advert without the bit drops the record, so a downgrade that
    /// advertises means not ready.
    #[must_use]
    pub fn registry_bit_ready(&self, agent_id: &AgentId, bit: u64) -> bool {
        self.verified_registry_supports(agent_id, bit) == Some(true)
            || self.sticky.lock().is_ok_and(|sticky| {
                sticky
                    .seen
                    .get(agent_id.as_bytes())
                    .is_some_and(|entry| entry.bits & bit == bit)
            })
    }

    /// #2135: set the agents the sticky record may hold: the members of
    /// this node's groups. A record outside the new scope is dropped. An
    /// agent new to the scope whose current verified advert shows a sticky
    /// bit is recorded at once, so a member whose advert arrived before it
    /// joined is not missed.
    pub fn set_sticky_scope(&self, scope: impl IntoIterator<Item = AgentId>) {
        let scope: std::collections::HashSet<[u8; 32]> =
            scope.into_iter().map(|agent| agent.0).collect();
        // Lock order inner → sticky, as in `insert`: no advert can land
        // between the cache read and the record update.
        let Ok(inner) = self.inner.lock() else {
            return;
        };
        let now = Instant::now();
        let current: Vec<([u8; 32], crate::dm::CapabilityRegistry, u64)> = inner
            .adverts
            .iter()
            .filter(|(id, entry)| {
                scope.contains(*id)
                    && entry.verified_advert
                    && entry.machine_id != [0; 32]
                    && now <= entry.expires_at
            })
            .map(|(id, entry)| {
                (
                    *id,
                    entry.capabilities.application_registry,
                    entry.created_at_unix_ms,
                )
            })
            .collect();
        let Ok(mut sticky) = self.sticky.lock() else {
            return;
        };
        let before = sticky.seen.len();
        sticky.seen.retain(|id, _| scope.contains(id));
        if sticky.seen.len() != before {
            sticky.generation += 1;
        }
        sticky.scope = scope;
        for (id, registry, created_at) in current {
            sticky.note(id, registry, created_at);
        }
    }

    /// #2135: the sticky record and its generation, for a writer that
    /// persists it when the generation changes.
    #[must_use]
    pub fn sticky_snapshot(&self) -> (u64, Vec<(AgentId, StickySeen)>) {
        let Ok(sticky) = self.sticky.lock() else {
            return (0, Vec::new());
        };
        let mut entries: Vec<(AgentId, StickySeen)> = sticky
            .seen
            .iter()
            .map(|(id, entry)| (AgentId(*id), *entry))
            .collect();
        entries.sort_by_key(|(id, _)| id.0);
        (sticky.generation, entries)
    }

    /// #2135: load a persisted sticky record at startup, after
    /// [`Self::set_sticky_scope`]. Entries outside the scope are not kept;
    /// an entry the store already holds keeps the one with the later advert.
    pub fn seed_sticky(&self, entries: impl IntoIterator<Item = (AgentId, StickySeen)>) {
        // Lock order inner → sticky, as in `insert`.
        let Ok(_inner) = self.inner.lock() else {
            return;
        };
        let Ok(mut sticky) = self.sticky.lock() else {
            return;
        };
        for (agent, entry) in entries {
            let bits = entry.bits & STICKY_REGISTRY_BITS;
            if bits == 0 || !sticky.scope.contains(&agent.0) {
                continue;
            }
            let newer = sticky.seen.get(&agent.0).is_none_or(|held| {
                entry.advert_created_at_unix_ms > held.advert_created_at_unix_ms
            });
            if newer {
                sticky.seen.insert(
                    agent.0,
                    StickySeen {
                        bits,
                        advert_created_at_unix_ms: entry.advert_created_at_unix_ms,
                    },
                );
            }
        }
    }

    /// Whether the newest CURRENT VERIFIED advert signed by `machine`
    /// supports `bit` (ADR 0089 S5 / ADR 0093 bit 2).
    ///
    /// `Some(false)` — a current verified advert that lacks the bit —
    /// lets callers skip evidence Hello/Lookup to that machine.
    /// `None` (unknown: no current verified advert for the machine,
    /// or only card-only/expired state) keeps the ADR 0093 rule: send
    /// once and let the peer's behaviour decide.
    pub fn machine_registry_supports(&self, machine: &MachineId, bit: u64) -> Option<bool> {
        let Ok(inner) = self.inner.lock() else {
            return None;
        };
        let now = Instant::now();
        inner
            .adverts
            .values()
            .filter(|entry| {
                entry.verified_advert
                    && entry.machine_id == machine.0
                    && entry.machine_id != [0; 32]
                    && now <= entry.expires_at
            })
            .max_by_key(|entry| entry.created_at_unix_ms)
            .map(|entry| entry.capabilities.application_registry.supports(bit))
    }

    /// Non-blocking capability read. `Err(())` defers on contention (or a
    /// poisoned lock); `Ok(None)` alone means genuinely unknown capability.
    pub(crate) fn try_machine_registry_supports(
        &self,
        machine: &MachineId,
        bit: u64,
    ) -> Result<Option<bool>, ()> {
        let inner = self.inner.try_lock().map_err(|_| ())?;
        let now = Instant::now();
        Ok(inner
            .adverts
            .values()
            .filter(|entry| {
                entry.verified_advert
                    && entry.machine_id == machine.0
                    && entry.machine_id != [0; 32]
                    && now <= entry.expires_at
            })
            .max_by_key(|entry| entry.created_at_unix_ms)
            .map(|entry| entry.capabilities.application_registry.supports(bit)))
    }

    /// Look up a peer's capability together with the machine that signed it.
    pub fn lookup_binding(&self, agent_id: &AgentId) -> Option<CapabilityBinding> {
        self.lookup_binding_at(agent_id, Instant::now())
    }

    pub(crate) fn lookup_binding_status(&self, agent_id: &AgentId) -> CapabilityLookupStatus {
        self.lookup_binding_status_at(agent_id, Instant::now())
    }

    pub(crate) fn lookup_binding_status_at(
        &self,
        agent_id: &AgentId,
        now: Instant,
    ) -> CapabilityLookupStatus {
        let Ok(mut inner) = self.inner.lock() else {
            return CapabilityLookupStatus::Missing;
        };
        let Some(entry) = inner.adverts.get(agent_id.as_bytes()) else {
            return CapabilityLookupStatus::Missing;
        };
        if now > entry.expires_at {
            inner.adverts.remove(agent_id.as_bytes());
            return CapabilityLookupStatus::Expired;
        }
        CapabilityLookupStatus::Fresh(CapabilityBinding {
            capabilities: entry.capabilities.clone(),
            machine_id: MachineId(entry.machine_id),
        })
    }

    #[cfg(test)]
    pub(crate) fn expire_advert_for_test(&self, agent_id: &AgentId) -> bool {
        let Ok(mut inner) = self.inner.lock() else {
            return false;
        };
        let Some(entry) = inner.adverts.get_mut(agent_id.as_bytes()) else {
            return false;
        };
        if let Some(past) = Instant::now().checked_sub(Duration::from_secs(1)) {
            entry.expires_at = past;
            true
        } else {
            false
        }
    }

    /// Testable clock seam for [`Self::lookup_binding`].
    pub fn lookup_binding_at(&self, agent_id: &AgentId, now: Instant) -> Option<CapabilityBinding> {
        match self.lookup_binding_status_at(agent_id, now) {
            CapabilityLookupStatus::Fresh(binding) => Some(binding),
            CapabilityLookupStatus::Expired | CapabilityLookupStatus::Missing => None,
        }
    }

    /// Look up a peer's capability as of `now`.
    ///
    /// Test seam over [`lookup`](Self::lookup): production callers always go
    /// through [`lookup`](Self::lookup), which passes `Instant::now()`.
    /// Exposing the clock lets the TTL-expiry unit test advance time
    /// deterministically instead of sleeping past a wall-clock boundary —
    /// the documented CI flake for that assertion (issue: CI de-flake).
    pub fn lookup_at(&self, agent_id: &AgentId, now: Instant) -> Option<DmCapabilities> {
        self.lookup_binding_at(agent_id, now)
            .map(|binding| binding.capabilities)
    }

    /// Would [`Self::insert`] accept an advert with this signed timestamp?
    ///
    /// Mirrors `insert`'s last-write-wins rule exactly — including the
    /// retained-expired-entry behaviour — but without the wall-clock TTL
    /// check, so the caller can decide *before* paying an ML-DSA-65
    /// verification whether the advert could change store state at all
    /// (#674). At the 600 s advert cadence nearly every advert on the mesh
    /// is one this store already holds at the same or newer timestamp.
    ///
    /// Skipping the verify for a `false` return is safe: the store only
    /// ever holds *verified* entries, a replayed old advert can never
    /// refresh the TTL (`insert` would reject it), and a genuinely newer
    /// advert returns `true` and is verified as before. A poisoned lock
    /// fails open — the verify path then decides, as it always did.
    pub(crate) fn would_accept_advert(&self, agent_id: &AgentId, created_at_unix_ms: u64) -> bool {
        let Ok(inner) = self.inner.lock() else {
            return true;
        };
        inner
            .adverts
            .get(agent_id.as_bytes())
            .is_none_or(|existing| created_at_unix_ms > existing.created_at_unix_ms)
    }

    /// Would [`Self::apply_digest_extension`] accept an extension with this
    /// signed timestamp? Same contract as [`Self::would_accept_advert`],
    /// mirroring `apply_digest_extension`'s rule that only a *fresh* cached
    /// extension blocks an equal-or-older one — an expired extension must
    /// not prefilter a re-publish, because the real path would accept it.
    pub(crate) fn would_accept_digest_extension(
        &self,
        agent_id: &AgentId,
        created_at_unix_ms: u64,
    ) -> bool {
        let Ok(inner) = self.inner.lock() else {
            return true;
        };
        inner
            .digest_exts
            .get(agent_id.as_bytes())
            .is_none_or(|existing| {
                Instant::now() > existing.expires_at
                    || created_at_unix_ms > existing.created_at_unix_ms
            })
    }

    /// Count one advert-family frame the service dropped at the freshness
    /// pre-check (#674) — diagnostics only.
    pub(crate) fn record_prefiltered_stale_advert(&self) {
        self.prefiltered_stale_adverts
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Adverts and digest extensions skipped by the freshness pre-check.
    pub(crate) fn prefiltered_stale_adverts(&self) -> u64 {
        self.prefiltered_stale_adverts.load(Ordering::Relaxed)
    }

    /// Insert / refresh a cache entry.
    ///
    /// `created_at_unix_ms` is the advert's signed sender-side timestamp and
    /// orders adverts from the same sender: an advert strictly older than the
    /// cached one is ignored. Gossip (epidemic broadcast) does not guarantee
    /// in-order delivery, so without this a daemon's startup `pending`
    /// (gossip_inbox=false) advert can arrive *after* its upgraded
    /// gossip-ready advert and clobber it — leaving every sender on the
    /// silent raw-QUIC fallback (`advert_cache_unusable`) until the next
    /// republish window. An equal timestamp is a replay and cannot extend the
    /// original expiry.
    ///
    /// Entry lifetime is derived from the *signed* timestamp, not from arrival
    /// time: a replayed advert therefore ages out on its own schedule instead
    /// of being renewed indefinitely by whoever rebroadcasts it.
    ///
    /// Returns `true` only when fresh signed state was inserted.
    pub fn insert(
        &self,
        agent_id: AgentId,
        machine_id: MachineId,
        capabilities: DmCapabilities,
        created_at_unix_ms: u64,
    ) -> bool {
        let Some(expires_at) = self.expiry_for_signed_timestamp(created_at_unix_ms, now_unix_ms())
        else {
            return false;
        };
        let now = Instant::now();
        let Ok(mut inner) = self.inner.lock() else {
            return false;
        };
        if let Some(existing) = inner.adverts.get(agent_id.as_bytes()) {
            if created_at_unix_ms <= existing.created_at_unix_ms {
                return false;
            }
        }
        let mut capabilities = capabilities;
        let durable = capabilities.supports_durable_app_ack();
        if machine_id.as_bytes() != &[0; 32] {
            if let Ok(mut sticky) = self.sticky.lock() {
                sticky.note(
                    *agent_id.as_bytes(),
                    capabilities.application_registry,
                    created_at_unix_ms,
                );
            }
        }
        // #448: the base advert rides the frozen v1 wire shape, so a
        // true `digest_support` bit arrives here only from a pre-fix
        // peer's v2-shaped advert (kept verbatim — the signer signed
        // those bytes). Our own extension record, when present, fresh,
        // and machine-bound, is the authoritative bit for this machine.
        if let Some(ext) = fresh_digest_ext(&inner.digest_exts, agent_id.as_bytes(), now) {
            if ext.machine_id == *machine_id.as_bytes() {
                capabilities.digest_support = ext.digest_support;
            }
        }
        let real_machine = machine_id.as_bytes() != &[0; 32];
        let verified_seq = if real_machine {
            inner.next_verified_seq = inner.next_verified_seq.wrapping_add(1).max(1);
            inner.next_verified_seq
        } else {
            0
        };
        inner.adverts.insert(
            *agent_id.as_bytes(),
            CachedAdvert {
                card_created_at_unix_ms: None,
                verified_advert: true,
                capabilities,
                machine_id: *machine_id.as_bytes(),
                expires_at,
                created_at_unix_ms,
                verified_seq,
            },
        );
        // #1158: the capability is now known (bit set or not). End the
        // obligation wait and let the outbox workers retry at once.
        if real_machine && inner.obligation_waits.remove(agent_id.as_bytes()).is_some() {
            let _ = self.obligation_adverts.send(agent_id);
        }
        // #1109 S2: a durable-capable advert may unblock held direct sends.
        if durable && real_machine {
            let _ = self.durable_adverts.send(agent_id);
        }
        drop(inner);
        if real_machine {
            self.targeted_neg_cache.clear(&agent_id);
        }
        true
    }

    /// Merge a verified [`DigestSupportExtension`] (#448).
    ///
    /// The bit lands immediately when a base advert from the SAME machine
    /// is cached, and otherwise waits in `digest_exts` for the next base
    /// advert — either arrival order converges. Ordering between
    /// extensions from the same agent is by signed timestamp (stale and
    /// replayed records are ignored, exactly like base adverts), and the
    /// machine binding is enforced at merge so an extension from a
    /// superseded daemon process can never speak for its successor.
    ///
    /// Returns `true` when fresh signed state was recorded.
    pub fn apply_digest_extension(
        &self,
        agent_id: AgentId,
        machine_id: MachineId,
        digest_support: bool,
        created_at_unix_ms: u64,
    ) -> bool {
        let now = Instant::now();
        let Some(expires_at) =
            self.expiry_for_signed_timestamp_at(created_at_unix_ms, now_unix_ms(), now)
        else {
            return false;
        };
        let Ok(mut inner) = self.inner.lock() else {
            return false;
        };
        if let Some(existing) = inner.digest_exts.get(agent_id.as_bytes()) {
            if now <= existing.expires_at && created_at_unix_ms <= existing.created_at_unix_ms {
                return false;
            }
        }
        let real_machine = machine_id.as_bytes() != &[0; 32];
        let verified_seq = if real_machine {
            inner.next_verified_seq = inner.next_verified_seq.wrapping_add(1).max(1);
            inner.next_verified_seq
        } else {
            0
        };
        inner.digest_exts.insert(
            *agent_id.as_bytes(),
            CachedDigestExt {
                machine_id: *machine_id.as_bytes(),
                digest_support,
                expires_at,
                created_at_unix_ms,
                verified_seq,
            },
        );
        if let Some(entry) = inner.adverts.get_mut(agent_id.as_bytes()) {
            if now <= entry.expires_at && entry.machine_id == *machine_id.as_bytes() {
                entry.capabilities.digest_support = digest_support;
            }
        }
        drop(inner);
        if real_machine {
            self.targeted_neg_cache.clear(&agent_id);
        }
        true
    }

    /// Insert capability material imported from an agent card, unless doing so
    /// would lower the protocol version of a live runtime advert.
    ///
    /// Cards remain useful for first contact and for refreshing same-version
    /// KEM/machine material. But a live daemon publishes its current runtime
    /// capability on the mesh, while a legacy or statically exported card may
    /// still claim v1 — and ADR 0030 §3 forbids an unsigned/stale source from
    /// lowering a live binding, which would make strict sends fail until the
    /// next mesh refresh.
    ///
    /// A current verified advert from the same machine retains its runtime
    /// capabilities and signed lifetime; a newer card refreshes only KEM material.
    /// Cards never authorize application bits or extend an advert's lifetime.
    ///
    /// Returns `true` when the card material was inserted.
    pub fn insert_from_card(
        &self,
        agent_id: AgentId,
        machine_id: MachineId,
        capabilities: DmCapabilities,
        created_at_unix_ms: u64,
    ) -> bool {
        let now = Instant::now();
        let Some(expires_at) =
            self.expiry_for_signed_timestamp_at(created_at_unix_ms, now_unix_ms(), now)
        else {
            return false;
        };
        let Ok(mut inner) = self.inner.lock() else {
            return false;
        };
        // #450: the card's signable bytes are frozen to the v1 caps
        // shape, so a card-carried `digest_support` bit is UNSIGNED —
        // clamping it here means a mid-flight flip can never steer relay
        // lane selection. Signed sources (the runtime advert and the
        // digest extension) are the only trust path for the bit.
        // #448 r2: the clamp must not ERASE signed knowledge either — a
        // later card import replaces the binding wholesale, so re-merge
        // a still-fresh extension from the SAME machine exactly like
        // `insert` does (review round 2: without this, one card import
        // knocked the bit off until the next extension publish, which
        // on-demand mode never emits).
        let mut capabilities = capabilities;
        capabilities.digest_support = false;
        capabilities.application_registry = Default::default();
        if let Some(ext) = fresh_digest_ext(&inner.digest_exts, agent_id.as_bytes(), now) {
            if ext.machine_id == *machine_id.as_bytes() {
                capabilities.digest_support = ext.digest_support;
            }
        }
        if let Some(existing) = inner.adverts.get_mut(agent_id.as_bytes()) {
            if created_at_unix_ms < existing.created_at_unix_ms {
                return false;
            }
            if now <= existing.expires_at
                && existing.capabilities.max_protocol_version > capabilities.max_protocol_version
            {
                return false;
            }
            if now <= existing.expires_at
                && existing.verified_advert
                && existing.machine_id == *machine_id.as_bytes()
            {
                let material_timestamp = existing
                    .card_created_at_unix_ms
                    .unwrap_or(existing.created_at_unix_ms);
                if created_at_unix_ms <= material_timestamp {
                    // An ambiguous card must never erase verified evidence.
                    return false;
                }
                existing.capabilities.kem_public_key = capabilities.kem_public_key;
                existing.capabilities.kem_algorithm = capabilities.kem_algorithm;
                existing.card_created_at_unix_ms = Some(created_at_unix_ms);
                return true;
            }
            if created_at_unix_ms == existing.created_at_unix_ms {
                let material_is_identical = existing.machine_id == *machine_id.as_bytes()
                    && existing.capabilities == capabilities;
                if !material_is_identical {
                    // Card timestamps have second precision. Two differently
                    // signed cards from the same second cannot be ordered, so
                    // fail closed rather than retain a possibly dead KEM key
                    // or guess that the import is newer. A runtime advert has
                    // millisecond precision and can install the unambiguous
                    // current binding.
                    inner.adverts.remove(agent_id.as_bytes());
                }
                return false;
            }
        }
        inner.adverts.insert(
            *agent_id.as_bytes(),
            CachedAdvert {
                card_created_at_unix_ms: Some(created_at_unix_ms),
                verified_advert: false,
                capabilities,
                machine_id: *machine_id.as_bytes(),
                expires_at,
                created_at_unix_ms,
                verified_seq: 0,
            },
        );
        true
    }

    fn expiry_for_signed_timestamp(
        &self,
        created_at_unix_ms: u64,
        now_unix_ms: u64,
    ) -> Option<Instant> {
        self.expiry_for_signed_timestamp_at(created_at_unix_ms, now_unix_ms, Instant::now())
    }

    fn expiry_for_signed_timestamp_at(
        &self,
        created_at_unix_ms: u64,
        now_unix_ms: u64,
        now: Instant,
    ) -> Option<Instant> {
        let ttl_ms = u64::try_from(self.ttl.as_millis()).unwrap_or(u64::MAX);
        if !timestamp_is_fresh_for_ttl(created_at_unix_ms, now_unix_ms, ttl_ms) {
            return None;
        }
        let remaining_ms = created_at_unix_ms
            .saturating_add(ttl_ms)
            .saturating_sub(now_unix_ms)
            // A tolerated future clock must not buy TTL + skew: every accepted
            // record expires no later than one local TTL from insertion.
            .min(ttl_ms);
        now.checked_add(Duration::from_millis(remaining_ms))
    }

    /// Read retained records without invoking the pruning capability lookup.
    pub(crate) fn digest_diagnostic_snapshot(
        &self,
        now: Instant,
        filter: Option<[u8; 32]>,
    ) -> crate::dm_digest_diagnostics::StoreSnapshot<
        crate::dm_digest_diagnostics::CapabilityObservation,
        crate::dm_digest_diagnostics::CapabilityTotals,
    > {
        use crate::dm_digest_diagnostics::{
            millis, select_key, CachedCapabilityObservation, CapabilityObservation,
            CapabilityTotals, ExtensionObservation, StoreSnapshot,
        };
        let Ok(inner) = self.inner.lock() else {
            return StoreSnapshot::unavailable();
        };
        let mut keys = std::collections::BTreeSet::new();
        let mut totals = CapabilityTotals::default();
        for (key, base) in &inner.adverts {
            totals.distinct_agents += 1;
            if now <= base.expires_at {
                totals.base_fresh += 1;
            } else {
                totals.base_expired_retained += 1;
            }
            select_key(&mut keys, *key, filter);
        }
        for (key, ext) in &inner.digest_exts {
            if !inner.adverts.contains_key(key) {
                totals.distinct_agents += 1;
            }
            totals.extension_present += 1;
            if now <= ext.expires_at {
                totals.extension_fresh += 1;
            } else {
                totals.extension_expired_retained += 1;
            }
            select_key(&mut keys, *key, filter);
        }
        let rows = keys
            .into_iter()
            .map(|key| {
                let base = inner.adverts.get(&key);
                let ext = inner.digest_exts.get(&key);
                (
                    key,
                    CapabilityObservation {
                        base_advert: base.map(|b| CachedCapabilityObservation {
                            digest_support: b.capabilities.digest_support,
                            machine_id: b.machine_id,
                            source: "advert",
                            state: if now <= b.expires_at {
                                "fresh"
                            } else {
                                "expired_retained"
                            },
                            advert_created_unix_ms: b.created_at_unix_ms,
                            expires_in_ms: millis(b.expires_at.saturating_duration_since(now)),
                        }),
                        digest_extension: ext.map(|e| ExtensionObservation {
                            digest_support: e.digest_support,
                            machine_id: e.machine_id,
                            source: "extension",
                            state: if now <= e.expires_at {
                                "fresh"
                            } else {
                                "expired_retained"
                            },
                            created_at_unix_ms: e.created_at_unix_ms,
                            expires_in_ms: millis(e.expires_at.saturating_duration_since(now)),
                            machine_matches_base: base.map(|b| b.machine_id == e.machine_id),
                        }),
                    },
                )
            })
            .collect();
        StoreSnapshot {
            totals: Some(totals),
            rows,
        }
    }

    /// Current cache size (diagnostic).
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .map(|g| g.adverts.len())
            .unwrap_or_default()
    }

    #[must_use]
    pub(crate) fn agent_ids(&self) -> Vec<AgentId> {
        self.inner
            .lock()
            .map(|g| g.adverts.keys().copied().map(AgentId).collect())
            .unwrap_or_default()
    }

    /// True if empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Current unix-ms (convenience mirror of `dm::now_unix_ms` to keep this
/// module's dependencies narrow).
#[must_use]
pub fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registry_caps(bits: u64) -> DmCapabilities {
        let mut caps = DmCapabilities::v1_gossip_ready(vec![42; 1184]);
        caps.application_registry = crate::dm::CapabilityRegistry { version: 1, bits };
        caps
    }

    const STICKY_BIT: u64 = crate::dm::CapabilityRegistry::REMOVAL_COMMIT_BINDING_V1;

    /// #2173 review (blocker 1): 20,000 adverts from agents outside this
    /// node's groups neither record nor push out a member's sticky bit, so
    /// mesh growth or a flood of fresh keys cannot bring back the legacy
    /// binding.
    #[test]
    fn non_member_adverts_never_touch_a_members_sticky_record() {
        let store = CapabilityStore::new();
        let member = AgentId([1; 32]);
        store.set_sticky_scope([member]);
        let now = now_unix_ms();
        assert!(store.insert(member, MachineId([4; 32]), registry_caps(STICKY_BIT), now));
        for n in 0..20_000u32 {
            let mut id = [0xee; 32];
            id[..4].copy_from_slice(&n.to_le_bytes());
            store.insert(
                AgentId(id),
                MachineId([4; 32]),
                registry_caps(STICKY_BIT),
                now,
            );
        }
        let (_, entries) = store.sticky_snapshot();
        assert_eq!(entries.len(), 1, "only the member is recorded");
        assert_eq!(entries[0].0, member);
    }

    /// A member that leaves every local group loses its record; the other
    /// member keeps its own.
    #[test]
    fn a_member_that_leaves_every_group_is_dropped() {
        let store = CapabilityStore::new();
        let (stays, leaves) = (AgentId([1; 32]), AgentId([2; 32]));
        store.set_sticky_scope([stays, leaves]);
        let now = now_unix_ms();
        for agent in [stays, leaves] {
            assert!(store.insert(agent, MachineId([4; 32]), registry_caps(STICKY_BIT), now));
        }
        store.set_sticky_scope([stays]);
        let (_, entries) = store.sticky_snapshot();
        assert_eq!(
            entries.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
            vec![stays]
        );
    }

    /// A member whose advert arrived before it joined is recorded when it
    /// enters the scope.
    #[test]
    fn an_advert_seen_before_joining_counts_at_join() {
        let store = CapabilityStore::new();
        let member = AgentId([3; 32]);
        assert!(store.insert(
            member,
            MachineId([4; 32]),
            registry_caps(STICKY_BIT),
            now_unix_ms()
        ));
        assert!(store.sticky_snapshot().1.is_empty(), "not a member yet");
        store.set_sticky_scope([member]);
        assert_eq!(store.sticky_snapshot().1.len(), 1);
    }

    /// An advert with the same signed `created_at` as the one that set the
    /// record (a replay of it, or an advert without the bit stamped the same
    /// millisecond) does not clear the record.
    #[test]
    fn an_advert_with_an_equal_timestamp_does_not_clear_the_record() {
        let member = AgentId([6; 32]);
        let at = now_unix_ms() - 1_000;
        let store = CapabilityStore::new();
        store.set_sticky_scope([member]);
        store.seed_sticky([(
            member,
            StickySeen {
                bits: STICKY_BIT,
                advert_created_at_unix_ms: at,
            },
        )]);
        assert!(store.insert(member, MachineId([4; 32]), registry_caps(0), at));
        assert_eq!(store.sticky_snapshot().1.len(), 1);
        assert!(store.registry_bit_ready(&member, STICKY_BIT));
    }

    /// #2173 review (item 4): after a restart, a replayed advert older than
    /// the one that set the record, without the bit, neither clears the
    /// record nor makes the member not ready. A newer advert without the
    /// bit (a real downgrade) does both.
    #[test]
    fn only_a_newer_advert_without_the_bit_clears_the_record() {
        let member = AgentId([5; 32]);
        let now = now_unix_ms();
        let before = CapabilityStore::new();
        before.set_sticky_scope([member]);
        assert!(before.insert(
            member,
            MachineId([4; 32]),
            registry_caps(STICKY_BIT),
            now - 1_000
        ));
        let (_, saved) = before.sticky_snapshot();

        let after = CapabilityStore::new();
        after.set_sticky_scope([member]);
        after.seed_sticky(saved);
        assert!(after.insert(member, MachineId([4; 32]), registry_caps(0), now - 2_000));
        assert!(
            after.registry_bit_ready(&member, STICKY_BIT),
            "a replay changes nothing"
        );
        assert_eq!(after.sticky_snapshot().1.len(), 1);
        assert!(after.insert(member, MachineId([4; 32]), registry_caps(0), now));
        assert!(
            !after.registry_bit_ready(&member, STICKY_BIT),
            "a downgrade clears it"
        );
        assert!(after.sticky_snapshot().1.is_empty());
    }

    /// #1776: a binding is gossip-usable only with a real machine, the
    /// gossip-inbox capability and KEM material. Each missing part alone
    /// must reject it, so a stale or partial advert cannot satisfy the
    /// no-requirement refresh or the Welcome fetch addressability check.
    #[test]
    fn binding_is_gossip_usable_requires_machine_inbox_and_kem_key() {
        let usable = CapabilityBinding {
            capabilities: DmCapabilities::v1_gossip_ready(vec![7u8; 1184]),
            machine_id: MachineId([2u8; 32]),
        };
        assert!(binding_is_gossip_usable(&usable));

        let zero_machine = CapabilityBinding {
            machine_id: MachineId([0u8; 32]),
            ..usable.clone()
        };
        assert!(!binding_is_gossip_usable(&zero_machine), "zeroed machine");

        let mut no_inbox = usable.clone();
        no_inbox.capabilities.gossip_inbox = false;
        assert!(!binding_is_gossip_usable(&no_inbox), "no gossip inbox");

        let mut no_kem = usable.clone();
        no_kem.capabilities.kem_public_key = Vec::new();
        assert!(!binding_is_gossip_usable(&no_kem), "empty KEM key");

        let pending = CapabilityBinding {
            capabilities: DmCapabilities::pending(),
            machine_id: MachineId([2u8; 32]),
        };
        assert!(!binding_is_gossip_usable(&pending), "pending advert");
    }

    /// WHY: #1109 S2 the direct-send outbox retries a recipient's held
    /// sends when its durable-capable advert arrives, and only then.
    #[test]
    fn issue1109_durable_advert_is_signalled_for_that_agent_only() {
        let store = CapabilityStore::new();
        let mut rx = store.subscribe_durable_adverts();
        let mut durable = DmCapabilities::v1_gossip_ready(vec![7u8; 1184]);
        durable.max_protocol_version = crate::dm::DM_PROTOCOL_DURABLE_ACK;
        let now = now_unix_ms();
        assert!(store.insert(
            AgentId([1; 32]),
            MachineId([2; 32]),
            DmCapabilities::pending(),
            now
        ));
        assert!(
            rx.try_recv().is_err(),
            "a non-durable advert is not signalled"
        );
        assert!(store.insert(AgentId([3; 32]), MachineId([4; 32]), durable, now));
        assert_eq!(rx.try_recv().expect("signalled"), AgentId([3; 32]));
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn capability_store_insert_and_lookup() {
        let store = CapabilityStore::new();
        let agent_id = AgentId([1u8; 32]);
        let machine_id = MachineId([2u8; 32]);
        let caps = DmCapabilities::v1_gossip_ready(vec![0u8; 1184]);
        assert!(store.lookup(&agent_id).is_none());
        assert!(store.insert(agent_id, machine_id, caps.clone(), now_unix_ms()));
        let got = store.lookup(&agent_id).expect("hit");
        assert_eq!(got.max_protocol_version, caps.max_protocol_version);
        assert_eq!(got.gossip_inbox, caps.gossip_inbox);
        let binding = store.lookup_binding(&agent_id).expect("bound hit");
        assert_eq!(binding.machine_id, machine_id);
    }

    #[test]
    fn verified_max_envelope_bytes_needs_a_current_advert_from_the_machine() {
        let store = CapabilityStore::new();
        let (agent, machine) = (AgentId([1; 32]), MachineId([2; 32]));
        let caps = DmCapabilities::v1_gossip_ready(vec![7u8; 1184]);
        assert_eq!(store.verified_max_envelope_bytes(&agent, None), None);

        assert!(store.insert_from_card(agent, machine, caps.clone(), now_unix_ms()));
        assert_eq!(
            store.verified_max_envelope_bytes(&agent, Some(machine)),
            None,
            "a contact card is not a verified advert"
        );

        assert!(store.insert(agent, machine, caps, now_unix_ms() + 1));
        let cap = Some(crate::dm::MAX_ENVELOPE_BYTES);
        assert_eq!(store.verified_max_envelope_bytes(&agent, None), cap);
        assert_eq!(
            store.verified_max_envelope_bytes(&agent, Some(machine)),
            cap
        );
        assert_eq!(
            store.verified_max_envelope_bytes(&agent, Some(MachineId([3; 32]))),
            None
        );

        assert!(store.expire_advert_for_test(&agent));
        assert_eq!(store.verified_max_envelope_bytes(&agent, None), None);
    }

    /// Gossip delivers adverts out of order. A daemon publishes a `pending`
    /// (no gossip inbox) advert at startup and an upgraded gossip-ready one
    /// once its KEM key is wired; if the stale pending advert arrives last it
    /// must NOT clobber the ready one — that routes every DM to the silent
    /// raw-QUIC fallback and the recipient's app never sees them (the
    /// PR #100 dogfood group_join black-hole).
    #[test]
    fn capability_store_ignores_stale_out_of_order_advert() {
        let store = CapabilityStore::new();
        let agent_id = AgentId([5u8; 32]);
        let machine_id = MachineId([6u8; 32]);
        let issued_at = now_unix_ms();
        assert!(store.insert(
            agent_id,
            machine_id,
            DmCapabilities::v1_gossip_ready(vec![0u8; 1184]),
            issued_at + 1,
        ));
        // Older pending advert delivered late: ignored.
        assert!(!store.insert(agent_id, machine_id, DmCapabilities::pending(), issued_at));
        let got = store.lookup(&agent_id).expect("hit");
        assert!(
            got.gossip_inbox && !got.kem_public_key.is_empty(),
            "stale pending advert must not downgrade a usable cached advert"
        );
        // A genuinely fresher downgrade (e.g. daemon restarted pre-KEM) still
        // applies — ordering, not blanket downgrade protection.
        assert!(store.insert(
            agent_id,
            machine_id,
            DmCapabilities::pending(),
            issued_at + 2
        ));
        let got = store.lookup(&agent_id).expect("hit");
        assert!(
            !got.gossip_inbox,
            "fresher advert must win regardless of content"
        );
    }

    #[test]
    fn capability_store_expires_on_ttl() {
        // Deterministic: insert derives `expires_at` from the signed
        // timestamp, then the test queries `lookup_at` at a synthetic future
        // instant past the TTL. No wall-clock sleep is involved, so CI
        // scheduling jitter can never push the "present" lookup past the TTL
        // boundary — the prior flake.
        let ttl = Duration::from_secs(60);
        let store = CapabilityStore::with_ttl(ttl);
        let agent_id = AgentId([3u8; 32]);
        let machine_id = MachineId([4u8; 32]);
        assert!(store.insert(
            agent_id,
            machine_id,
            DmCapabilities::v1_gossip_ready(vec![0u8; 1184]),
            now_unix_ms(),
        ));
        // The signed timestamp was captured immediately before insertion, so
        // a lookup at "now" is well within the TTL.
        let now = Instant::now();
        assert!(
            store.lookup_at(&agent_id, now).is_some(),
            "entry must be present within the TTL"
        );
        // Advance a deterministic span past the TTL and re-query.
        let after_ttl = now + ttl + Duration::from_millis(1);
        assert!(
            store.lookup_at(&agent_id, after_ttl).is_none(),
            "entry must be evicted once the TTL elapses"
        );
    }

    /// ADR 0030 §3: "a live binding's version is never lowered by an unsigned
    /// source". A legacy card claiming v1 must not quarantine the live v2
    /// advert, or every strict send to that peer 409s until the next mesh
    /// refresh.
    #[test]
    fn v1_card_cannot_downgrade_a_live_v2_runtime_binding() {
        let store = CapabilityStore::new();
        let agent_id = AgentId([0x71; 32]);
        let runtime_machine = MachineId([0x72; 32]);
        let runtime_key = vec![0x73; 1184];
        let issued_at = now_unix_ms();
        assert!(store.insert(
            agent_id,
            runtime_machine,
            DmCapabilities::v2_durable_gossip_ready(runtime_key.clone()),
            issued_at,
        ));

        assert!(!store.insert_from_card(
            agent_id,
            MachineId([0x74; 32]),
            DmCapabilities::v1_gossip_ready(vec![0x75; 1184]),
            issued_at + 1,
        ));

        let binding = store.lookup_binding(&agent_id).expect("runtime binding");
        assert_eq!(binding.machine_id, runtime_machine);
        assert!(binding.capabilities.supports_durable_app_ack());
        assert_eq!(binding.capabilities.kem_public_key, runtime_key);
    }

    /// Same-version card imports are still the first-contact path, so a newer
    /// card must refresh the machine + KEM material it carries.
    #[test]
    fn newer_same_version_card_refreshes_the_binding() {
        let store = CapabilityStore::new();
        let agent_id = AgentId([0x81; 32]);
        let refreshed_machine = MachineId([0x83; 32]);
        let issued_at = now_unix_ms();
        assert!(store.insert_from_card(
            agent_id,
            MachineId([0x82; 32]),
            DmCapabilities::v1_gossip_ready(vec![0x84; 1184]),
            issued_at,
        ));
        assert!(store.insert_from_card(
            agent_id,
            refreshed_machine,
            DmCapabilities::v1_gossip_ready(vec![0x85; 1184]),
            issued_at + 1,
        ));

        let binding = store
            .lookup_binding(&agent_id)
            .expect("refreshed card binding");
        assert_eq!(binding.machine_id, refreshed_machine);
        assert_eq!(binding.capabilities.max_protocol_version, 1);
        assert_eq!(binding.capabilities.kem_public_key, vec![0x85; 1184]);
    }

    /// Card timestamps have second precision, so two differently signed cards
    /// from the same second cannot be ordered. Retaining either one risks
    /// pinning a dead KEM key, so the ambiguous entry is dropped and only a
    /// millisecond-precision runtime advert can reinstate a binding.
    #[test]
    fn conflicting_same_timestamp_cards_quarantine_until_a_fresh_advert() {
        let store = CapabilityStore::new();
        let agent = AgentId([0xB1; 32]);
        let machine_a = MachineId([0xB2; 32]);
        let machine_b = MachineId([0xB3; 32]);
        let kem_b = vec![0xB5; 1184];
        let card_created_at_ms = now_unix_ms();

        assert!(store.insert_from_card(
            agent,
            machine_a,
            DmCapabilities::v1_gossip_ready(vec![0xB4; 1184]),
            card_created_at_ms,
        ));
        assert!(!store.insert_from_card(
            agent,
            machine_b,
            DmCapabilities::v1_gossip_ready(kem_b.clone()),
            card_created_at_ms,
        ));
        assert!(
            store.lookup_binding(&agent).is_none(),
            "an ambiguous same-second restart must not retain the dead A binding"
        );

        assert!(store.insert(
            agent,
            machine_b,
            DmCapabilities::v2_durable_gossip_ready(kem_b.clone()),
            card_created_at_ms + 1,
        ));
        let binding = store.lookup_binding(&agent).expect("fresh B binding");
        assert_eq!(binding.machine_id, machine_b);
        assert_eq!(binding.capabilities.kem_public_key, kem_b);
    }

    /// Expiry follows the *signed* timestamp. A replayed advert must neither
    /// be accepted nor renew the original entry's lifetime, and a future-dated
    /// one must not buy more than one local TTL.
    #[test]
    fn signed_time_window_rejects_stale_future_and_replayed_adverts() {
        let ttl = Duration::from_secs(60);
        let store = CapabilityStore::with_ttl(ttl);
        let now_ms = now_unix_ms();
        let agent = AgentId([0x91; 32]);
        let first_machine = MachineId([0x92; 32]);
        let caps = DmCapabilities::v2_durable_gossip_ready(vec![0x94; 1184]);

        // Older than the TTL, and further ahead than the tolerated skew.
        assert!(!store.insert(agent, first_machine, caps.clone(), now_ms - 61_000));
        assert!(!store.insert(
            agent,
            first_machine,
            caps.clone(),
            now_ms + MAX_CAPABILITY_FUTURE_SKEW_SECS * 1_000 + 1_000,
        ));
        assert!(store.lookup_binding(&agent).is_none());

        let issued_at = now_ms - 59_000;
        assert!(store.insert(agent, first_machine, caps.clone(), issued_at));
        // Replay of the same signed advert from a different machine: rejected.
        assert!(!store.insert(agent, MachineId([0x93; 32]), caps, issued_at));
        let retained = store.lookup_binding(&agent).expect("original binding");
        assert_eq!(retained.machine_id, first_machine);
        // The replay did not extend the original expiry, which is ~1s away.
        let after_original_expiry = Instant::now() + Duration::from_millis(1_100);
        assert!(store
            .lookup_binding_at(&agent, after_original_expiry)
            .is_none());
    }

    /// A tolerated future clock must not extend an entry past one local TTL.
    #[test]
    fn future_dated_advert_expires_within_one_local_ttl() {
        let ttl = Duration::from_secs(1);
        let store = CapabilityStore::with_ttl(ttl);
        let agent = AgentId([0xA1; 32]);
        let future_issued_at = now_unix_ms() + MAX_CAPABILITY_FUTURE_SKEW_SECS * 1_000;

        assert!(store.insert(
            agent,
            MachineId([0xA2; 32]),
            DmCapabilities::v2_durable_gossip_ready(vec![0xA3; 1184]),
            future_issued_at,
        ));
        assert!(
            store.lookup_binding(&agent).is_some(),
            "a successful insert must be immediately observable"
        );
        let after_local_ttl = Instant::now() + ttl + Duration::from_millis(1);
        assert!(
            store.lookup_binding_at(&agent, after_local_ttl).is_none(),
            "future clock skew must not extend a one-second local TTL"
        );
    }

    #[test]
    fn advert_signed_bytes_deterministic() {
        let advert = CapabilityAdvert {
            protocol_version: 1,
            agent_id: [7u8; 32],
            machine_id: [8u8; 32],
            created_at_unix_ms: 1_234_567_890_000,
            capabilities: DmCapabilities::v1_gossip_ready(vec![0u8; 1184]),
            signature: vec![0u8; 64],
        };
        let a = advert.signed_bytes().expect("signed bytes");
        let b = advert.signed_bytes().expect("signed bytes 2");
        assert_eq!(a, b);
        assert!(a.starts_with(ADVERT_SIGN_DOMAIN));
    }

    #[test]
    fn false_digest_support_encodes_byte_identical_to_v1_caps() {
        // Why (#437 round 4): `digest_support: false` must serialize to
        // the EXACT pre-#437 caps bytes (skip-when-false), so old peers
        // that never learn about the bit keep verifying our adverts and
        // cards unchanged.
        let mut caps = DmCapabilities::v1_gossip_ready(vec![5u8; 16]);
        caps.digest_support = false;
        let v1_caps = crate::dm::DmCapabilitiesV1Wire {
            max_protocol_version: caps.max_protocol_version,
            gossip_inbox: caps.gossip_inbox,
            kem_algorithm: caps.kem_algorithm.clone(),
            max_envelope_bytes: caps.max_envelope_bytes,
            kem_public_key: caps.kem_public_key.clone(),
        };
        assert_eq!(
            postcard::to_allocvec(&caps).expect("v2-false encode"),
            postcard::to_allocvec(&v1_caps).expect("v1 encode"),
            "a false digest_support bit must be wire-invisible"
        );

        // True appends exactly one byte.
        caps.digest_support = true;
        let enc_true = postcard::to_allocvec(&caps).expect("v2-true encode");
        let enc_false = {
            caps.digest_support = false;
            postcard::to_allocvec(&caps).expect("v2-false encode")
        };
        assert_eq!(enc_true.len(), enc_false.len() + 1);
        assert!(enc_true.starts_with(&enc_false));
    }

    #[test]
    fn legacy_advert_decodes_and_verifies_on_new_node() {
        // Why (#437 round 4): new nodes must keep reading OLD peers'
        // adverts — the caps struct sits before `signature` in the
        // positional encoding, so a naive v2-only decode misparses. The
        // two-stage decode recovers the v1 shape, and because a
        // v1-decoded advert has digest_support=false (omitted on
        // re-serialize), signature verification still passes against
        // the signer's original bytes.
        use crate::gossip::SigningContext;
        use crate::identity::AgentKeypair;

        let kp = AgentKeypair::generate().expect("keypair");
        let signing = SigningContext::from_keypair(&kp);
        let v1_caps = crate::dm::DmCapabilitiesV1Wire {
            max_protocol_version: 1,
            gossip_inbox: true,
            kem_algorithm: "ML-KEM-768".to_string(),
            max_envelope_bytes: crate::dm::MAX_ENVELOPE_BYTES,
            kem_public_key: vec![7u8; 16],
        };
        let mut v1 = CapabilityAdvertV1Wire {
            protocol_version: 1,
            agent_id: *signing.agent_id.as_bytes(),
            machine_id: [9u8; 32],
            created_at_unix_ms: 1_700_000_000_000,
            capabilities: v1_caps,
            signature: Vec::new(),
        };
        // Sign over the v1 signed-bytes shape (what an old node computed).
        let mut sign_buf = Vec::new();
        sign_buf.extend_from_slice(ADVERT_SIGN_DOMAIN);
        sign_buf.extend_from_slice(&v1.protocol_version.to_be_bytes());
        sign_buf.extend_from_slice(&v1.agent_id);
        sign_buf.extend_from_slice(&v1.machine_id);
        sign_buf.extend_from_slice(&v1.created_at_unix_ms.to_be_bytes());
        sign_buf.extend_from_slice(&postcard::to_stdvec(&v1.capabilities).expect("caps"));
        v1.signature = signing.sign(&sign_buf).expect("sign v1 advert");

        let wire = postcard::to_allocvec(&v1).expect("v1 advert encode");
        // The v2 struct alone must fail (positional)...
        assert!(postcard::from_bytes::<CapabilityAdvert>(&wire).is_err());
        // ...the two-stage decode recovers it, unbound...
        let decoded = CapabilityAdvert::from_postcard(&wire).expect("two-stage decode");
        assert!(!decoded.capabilities.digest_support);
        // ...and it still verifies (re-serialization omits the false bit).
        assert!(crate::dm_capability_service::verify_advert_signature(
            &decoded,
            &signing.public_key_bytes
        ));
    }

    // ------------------------------------------------------------------
    // #448 mixed-fleet fixtures: the published advert vs the v0.40.4
    // decoder (`CapabilityAdvertV1Wire` IS that decoder's struct shape)
    // ------------------------------------------------------------------

    /// #448: an advert built by THIS build from `digest_support: true`
    /// caps must be byte-identical v1 shape — a v0.40.4 peer decodes it
    /// with its own single-struct parser, recomputes the signed bytes
    /// over the five-field caps, and the signature must verify. Before
    /// the freeze the true bit made the whole advert undecodable for old
    /// peers and they silently dropped it (#448).
    #[test]
    fn true_caps_advert_from_new_code_is_old_decoder_verifiable() {
        use crate::gossip::SigningContext;
        use crate::identity::AgentKeypair;

        let kp = AgentKeypair::generate().expect("keypair");
        let signing = SigningContext::from_keypair(&kp);
        let machine = [0x4D; 32];
        let caps = DmCapabilities::v2_durable_gossip_ready(vec![7u8; 1184]);
        assert!(caps.digest_support);

        let encoded = crate::dm_capability_service::build_signed_advert(
            &signing,
            signing.agent_id,
            MachineId(machine),
            caps,
        )
        .expect("build advert");

        // Proof of v1 shape: the new single-struct (v2) decode FAILS on
        // these bytes — only the legacy stage can read them.
        assert!(
            postcard::from_bytes::<CapabilityAdvert>(&encoded).is_err(),
            "the published advert must be v1-shaped, not v2"
        );
        // ...and the two-stage decode lifts it with digest_support=false.
        let decoded = CapabilityAdvert::from_postcard(&encoded).expect("two-stage decode");
        assert!(!decoded.capabilities.digest_support);

        // The v0.40.4 decoder replica: its own struct, its own signed
        // bytes, its own verify — all against the wire bytes we emitted.
        let old = postcard::from_bytes::<CapabilityAdvertV1Wire>(&encoded)
            .expect("v0.40.4 single-struct decode");
        // Old peers retain FULL v1 capability knowledge: protocol version,
        // inbox, and the KEM key are all present.
        assert_eq!(old.capabilities.max_protocol_version, 2);
        assert!(old.capabilities.gossip_inbox);
        assert!(!old.capabilities.kem_public_key.is_empty());

        let mut old_sign_buf = Vec::new();
        old_sign_buf.extend_from_slice(ADVERT_SIGN_DOMAIN);
        old_sign_buf.extend_from_slice(&old.protocol_version.to_be_bytes());
        old_sign_buf.extend_from_slice(&old.agent_id);
        old_sign_buf.extend_from_slice(&old.machine_id);
        old_sign_buf.extend_from_slice(&old.created_at_unix_ms.to_be_bytes());
        old_sign_buf.extend_from_slice(&postcard::to_stdvec(&old.capabilities).expect("caps"));
        let public_key =
            ant_quic::MlDsaPublicKey::from_bytes(&signing.public_key_bytes).expect("pk");
        let signature =
            ant_quic::crypto::raw_public_keys::pqc::MlDsaSignature::from_bytes(&old.signature)
                .expect("sig");
        assert!(
            ant_quic::crypto::raw_public_keys::pqc::verify_with_ml_dsa(
                &public_key,
                &old_sign_buf,
                &signature
            )
            .is_ok(),
            "a digest_support=true advert from this build must decode and verify on a v0.40.4 peer"
        );
    }

    // ------------------------------------------------------------------
    // #448 digest extension: store merge semantics
    // ------------------------------------------------------------------

    /// Either arrival order converges: extension first waits in the
    /// digest lane; the next base advert merges it at insert.
    #[test]
    fn digest_extension_before_base_advert_merges_on_arrival() {
        let store = CapabilityStore::new();
        let agent = AgentId([0xC1; 32]);
        let machine = MachineId([0xC2; 32]);
        let now = now_unix_ms();

        assert!(store.apply_digest_extension(agent, machine, true, now));
        assert!(
            store.lookup(&agent).is_none(),
            "an extension alone must not fabricate a capability binding"
        );
        assert!(store.insert(
            agent,
            machine,
            DmCapabilities::v2_durable_gossip_ready(vec![0xC3; 1184]),
            now + 1,
        ));
        let caps = store.lookup(&agent).expect("merged binding");
        assert!(
            caps.digest_support,
            "the pending extension merges at insert"
        );
    }

    /// The common order: base advert first, extension lands afterwards.
    #[test]
    fn digest_extension_after_base_advert_applies_immediately() {
        let store = CapabilityStore::new();
        let agent = AgentId([0xD1; 32]);
        let machine = MachineId([0xD2; 32]);
        let now = now_unix_ms();
        let mut base_caps = DmCapabilities::v2_durable_gossip_ready(vec![0xD3; 1184]);
        // Simulate exactly what the two-stage decode hands insert() for
        // our own published (v1-shaped) advert: no digest knowledge.
        base_caps.digest_support = false;
        assert!(store.insert(agent, machine, base_caps, now));
        assert!(
            !store.lookup(&agent).expect("binding").digest_support,
            "a v1-shaped base advert carries no digest knowledge"
        );
        assert!(store.apply_digest_extension(agent, machine, true, now + 1));
        assert!(
            store.lookup(&agent).expect("binding").digest_support,
            "the extension flips the merged bit in place"
        );
    }

    /// The extension is machine-bound: after daemon churn, an extension
    /// from the superseded machine must not speak for the successor.
    #[test]
    fn digest_extension_is_machine_bound() {
        let store = CapabilityStore::new();
        let agent = AgentId([0xE1; 32]);
        let machine_a = MachineId([0xE2; 32]);
        let machine_b = MachineId([0xE3; 32]);
        let now = now_unix_ms();
        let mut base_caps = DmCapabilities::v2_durable_gossip_ready(vec![0xE4; 1184]);
        assert!(store.apply_digest_extension(agent, machine_a, true, now));
        base_caps.digest_support = false;
        assert!(store.insert(agent, machine_b, base_caps, now + 1));
        assert!(
            !store.lookup(&agent).expect("binding").digest_support,
            "an extension from another machine must not merge"
        );
    }

    /// Stale, replayed, and future-skewed extensions are rejected with
    /// the same freshness rules as base adverts.
    #[test]
    fn digest_extension_rejects_replay_and_stale_timestamps() {
        let store = CapabilityStore::new();
        let agent = AgentId([0xF1; 32]);
        let machine = MachineId([0xF2; 32]);
        let now = now_unix_ms();

        // Older than the TTL.
        assert!(!store.apply_digest_extension(agent, machine, true, now - 901_000));
        // Further ahead than the tolerated skew.
        assert!(!store.apply_digest_extension(
            agent,
            machine,
            true,
            now + MAX_CAPABILITY_FUTURE_SKEW_SECS * 1_000 + 1_000
        ));
        // Fresh, then a stale replay and an equal-timestamp replay.
        assert!(store.apply_digest_extension(agent, machine, true, now));
        assert!(!store.apply_digest_extension(agent, machine, false, now - 1));
        assert!(!store.apply_digest_extension(agent, machine, false, now));
        // A genuinely fresher record still wins.
        assert!(store.apply_digest_extension(agent, machine, false, now + 1));

        // An expired extension must not color a later base-advert insert.
        let short_ttl = CapabilityStore::with_ttl(Duration::from_secs(1));
        let other = AgentId([0xF3; 32]);
        assert!(short_ttl.apply_digest_extension(other, machine, true, now));
        std::thread::sleep(Duration::from_millis(1_100));
        // The base advert is dated AFTER the sleep (fresh wall clock);
        // only the extension record has expired by then.
        let mut late_caps = DmCapabilities::v2_durable_gossip_ready(vec![0xF4; 1184]);
        late_caps.digest_support = false;
        assert!(short_ttl.insert(other, machine, late_caps, now_unix_ms()));
        assert!(
            !short_ttl.lookup(&other).expect("binding").digest_support,
            "an expired extension must not merge into a later advert"
        );
    }

    /// #450: the card signable bytes freeze to the v1 caps shape, so a
    /// card-carried digest bit is UNSIGNED — `insert_from_card` must
    /// clamp it and never let a mid-flight flip steer relay lane
    /// selection.
    #[test]
    fn card_imported_digest_bit_is_clamped_untrusted() {
        let store = CapabilityStore::new();
        let agent = AgentId([0x51; 32]);
        let machine = MachineId([0x52; 32]);
        let mut caps = DmCapabilities::v2_durable_gossip_ready(vec![0x53; 1184]);
        caps.digest_support = true;
        assert!(store.insert_from_card(agent, machine, caps, now_unix_ms()));
        assert!(
            !store.lookup(&agent).expect("card binding").digest_support,
            "the unsigned card bit must be clamped at the trust boundary"
        );
        // The signed extension remains the trust path for the bit.
        assert!(store.apply_digest_extension(agent, machine, true, now_unix_ms() + 1));
        assert!(store.lookup(&agent).expect("binding").digest_support);
    }

    /// Review r2 (#448): a later card import replaces the binding
    /// wholesale with a FRESH local timestamp, so the unconditional clamp
    /// used to erase a still-fresh, signed digest extension — in
    /// on-demand mode nothing republishes the extension, so the bit stayed
    /// lost indefinitely. The import must re-merge a fresh same-machine
    /// extension exactly like a base-advert insert does.
    #[test]
    fn card_import_preserves_a_fresh_signed_digest_extension() {
        let store = CapabilityStore::new();
        let agent = AgentId([0x54; 32]);
        let machine = MachineId([0x55; 32]);
        let now = now_unix_ms();

        // Signed knowledge lands first (extension before the card, and
        // also materialized into an existing base binding).
        assert!(store.apply_digest_extension(agent, machine, true, now));
        let mut base_caps = DmCapabilities::v2_durable_gossip_ready(vec![0x56; 1184]);
        base_caps.digest_support = false;
        assert!(store.insert(agent, machine, base_caps, now + 1));
        assert!(store.lookup(&agent).expect("binding").digest_support);

        // A same-version card import with a fresher local timestamp: the
        // unsigned card bit is still clamped, but the SIGNED bit must
        // survive the replacement.
        let mut card_caps = DmCapabilities::v2_durable_gossip_ready(vec![0x57; 1184]);
        card_caps.digest_support = true;
        assert!(store.insert_from_card(agent, machine, card_caps, now + 2));
        let binding = store.lookup_binding(&agent).expect("card-replaced binding");
        assert_eq!(binding.machine_id, machine);
        assert!(
            binding.capabilities.digest_support,
            "a fresh same-machine extension must survive a card import"
        );

        // Machine churn still bounds the merge: an extension from the OLD
        // machine never speaks for a card from a NEW machine.
        let machine_b = MachineId([0x58; 32]);
        let mut card_caps_b = DmCapabilities::v2_durable_gossip_ready(vec![0x59; 1184]);
        card_caps_b.digest_support = true;
        assert!(store.insert_from_card(agent, machine_b, card_caps_b, now + 3));
        assert!(
            !store
                .lookup(&agent)
                .expect("churned binding")
                .digest_support,
            "an extension from another machine must not ride a card import"
        );
    }
}

#[cfg(test)]
mod digest_diagnostic_tests {
    use super::*;
    use crate::dm_digest_diagnostics::{join_snapshots, MAX_PER_PEER_ROWS};
    use crate::peer_relay::PeerRelay;

    fn key(i: u16) -> [u8; 32] {
        let mut key = [0; 32];
        key[30..].copy_from_slice(&i.to_be_bytes());
        key
    }

    fn base(expires_at: Instant, digest_support: bool) -> CachedAdvert {
        CachedAdvert {
            card_created_at_unix_ms: None,
            verified_advert: true,
            capabilities: DmCapabilities {
                digest_support,
                ..DmCapabilities::pending()
            },
            machine_id: [7; 32],
            expires_at,
            created_at_unix_ms: 123,
            verified_seq: 1,
        }
    }

    fn wire(store: &CapabilityStore, now: Instant, filter: Option<[u8; 32]>) -> serde_json::Value {
        join_snapshots(
            store.digest_diagnostic_snapshot(now, filter),
            PeerRelay::default().digest_diagnostic_snapshot(now, filter),
            filter,
        )
    }

    #[test]
    fn sticky_base_and_independent_extension_metadata() {
        let store = CapabilityStore::new();
        let now = Instant::now();
        // Actual production insert and merge: a legacy true base needs no extension.
        let timestamp = now_unix_ms();
        assert!(store.insert(
            AgentId(key(1)),
            MachineId([7; 32]),
            DmCapabilities {
                digest_support: true,
                ..DmCapabilities::pending()
            },
            timestamp
        ));
        assert!(store.insert(
            AgentId(key(2)),
            MachineId([7; 32]),
            DmCapabilities::pending(),
            timestamp
        ));
        assert!(store.apply_digest_extension(AgentId(key(2)), MachineId([7; 32]), true, timestamp));
        // Deterministic expiry of the independent extension, with the base still fresh.
        store
            .inner
            .lock()
            .unwrap()
            .digest_exts
            .get_mut(&key(2))
            .unwrap()
            .expires_at = now;
        let view = wire(&store, now + Duration::from_millis(1), None);
        assert_eq!(view["rows"][0]["base_advert"]["digest_support"], true);
        assert!(view["rows"][0]["digest_extension"].is_null());
        assert_eq!(view["rows"][1]["base_advert"]["digest_support"], true);
        assert_eq!(view["rows"][1]["base_advert"]["state"], "fresh");
        assert_eq!(
            view["rows"][1]["digest_extension"]["state"],
            "expired_retained"
        );
        assert_eq!(
            view["rows"][1]["digest_extension"]["machine_matches_base"],
            true
        );
        assert_eq!(view["rows"][1]["digest_extension"]["source"], "extension");
    }

    #[test]
    fn extension_only_mismatch_expiry_and_snapshot_purity() {
        let store = CapabilityStore::new();
        let now = Instant::now();
        {
            let mut inner = store.inner.lock().unwrap();
            inner.adverts.insert(key(2), base(now, true));
            for i in [1, 2] {
                inner.digest_exts.insert(
                    key(i),
                    CachedDigestExt {
                        machine_id: [8; 32],
                        digest_support: false,
                        expires_at: now,
                        created_at_unix_ms: 456,
                        verified_seq: 1,
                    },
                );
            }
        }
        let at = wire(&store, now, None);
        assert!(at["rows"][0]["base_advert"].is_null());
        assert!(at["rows"][0]["digest_extension"]["machine_matches_base"].is_null());
        assert_eq!(
            at["rows"][1]["digest_extension"]["machine_matches_base"],
            false
        );
        assert_eq!(
            at["rows"][1]["digest_extension"]["machine_id"],
            hex::encode([8; 32])
        );
        assert_eq!(at["rows"][1]["base_advert"]["advert_created_unix_ms"], 123);
        assert_eq!(at["rows"][1]["digest_extension"]["created_at_unix_ms"], 456);
        assert_eq!(at["totals"]["capability"]["base_fresh"], 1);
        assert_eq!(at["totals"]["capability"]["extension_fresh"], 2);
        let later = now + Duration::from_millis(1);
        let expired = wire(&store, later, None);
        assert_eq!(
            expired["rows"][1]["base_advert"]["state"],
            "expired_retained"
        );
        assert_eq!(
            expired["rows"][1]["digest_extension"]["state"],
            "expired_retained"
        );
        assert_eq!(at, wire(&store, now, None)); // every exported field unchanged at the same clock
        assert_eq!(expired, wire(&store, later, None));
        assert_eq!(store.inner.lock().unwrap().adverts.len(), 1);
        assert_eq!(store.inner.lock().unwrap().digest_exts.len(), 2);
        assert!(store.lookup_binding_at(&AgentId(key(2)), later).is_none());
        assert!(wire(&store, later, None)["rows"][1]["base_advert"].is_null());
    }

    #[test]
    fn bounded_distinct_selection_and_exact_omitted_agent() {
        let store = CapabilityStore::new();
        let now = Instant::now();
        {
            let mut inner = store.inner.lock().unwrap();
            for i in (0..513).rev() {
                inner.adverts.insert(key(i), base(now, false));
                inner.digest_exts.insert(
                    key(i),
                    CachedDigestExt {
                        machine_id: [7; 32],
                        digest_support: true,
                        expires_at: now,
                        created_at_unix_ms: 456,
                        verified_seq: 1,
                    },
                );
            }
        }
        let snapshot = store.digest_diagnostic_snapshot(now, None);
        assert_eq!(snapshot.rows.len(), MAX_PER_PEER_ROWS);
        assert_eq!(snapshot.totals.as_ref().unwrap().distinct_agents, 513);
        let view = wire(&store, now, None);
        assert_eq!(view["totals"]["capability"]["extension_present"], 513);
        assert_eq!(view["truncated"], true);
        assert_eq!(view["rows"][511]["agent_id"], hex::encode(key(511)));
        let exact = wire(&store, now, Some(key(512)));
        assert_eq!(exact["rows"].as_array().unwrap().len(), 1);
        assert_eq!(exact["rows"][0]["agent_id"], hex::encode(key(512)));
        assert_eq!(exact["rows"][0]["capability_record_state"], "retained");
        assert_eq!(exact["truncated"], false);
    }

    #[test]
    fn poisoned_capability_is_unavailable_not_empty() {
        let store = CapabilityStore::new();
        let now = Instant::now();
        let _ = std::panic::catch_unwind(|| {
            let mut guard = store.inner.lock().unwrap();
            guard.adverts.insert(key(1), base(now, true));
            panic!("deliberate inert poison");
        });
        let view = wire(&store, now, Some(key(1)));
        assert!(view["totals"]["capability"].is_null());
        assert_eq!(view["store_state_capability"], "unavailable");
        assert_eq!(view["rows"][0]["capability_record_state"], "unavailable");
        assert!(view["rows"][0]["base_advert"].is_null());
        assert_eq!(view["rows"][0]["fresh_forward_downgrade_baseline"], false);
        assert_eq!(store.digest_diagnostic_snapshot(now, None).rows.len(), 0);
    }
}

#[cfg(test)]
mod s5_bit2_tests {
    use super::*;
    use crate::dm::CapabilityRegistry;

    fn caps_with(bits: u64) -> crate::dm::DmCapabilities {
        let mut caps = crate::dm::DmCapabilities::v1_gossip_ready(vec![42; 1184]);
        caps.application_registry = CapabilityRegistry { version: 1, bits };
        caps
    }

    #[test]
    fn current_registry_advertises_peer_evidence_v1() {
        let registry = CapabilityRegistry::current();
        assert!(registry.supports(CapabilityRegistry::PEER_EVIDENCE_V1));
        assert!(registry.supports(CapabilityRegistry::SHARE_GRANT_V1));
        assert!(registry.supports(CapabilityRegistry::PREDECESSOR_OFFER_V1));
        assert!(registry.supports(CapabilityRegistry::FILE_CONTROL_ACK_V1));
        assert!(registry.supports(CapabilityRegistry::GUI_SHOW_V1));
        assert!(registry.supports(CapabilityRegistry::KEY_REPUBLISH_V1));
        assert_eq!(CapabilityRegistry::FILE_CONTROL_ACK_V1, 1 << 3);
        let rows = canonical_registry_rows();
        let mut seen = std::collections::BTreeMap::new();
        for (bit, name) in &rows {
            assert!(
                seen.insert(*bit, *name).is_none(),
                "bit {bit} is allocated twice"
            );
        }
        let gui_bit = registry_bit(&rows, "gui_show_v1");
        assert_eq!(gui_bit, 10, "gui_show_v1 must take the lowest free bit");
        for (bit, name) in &rows {
            if *name == "gui_show_v1" {
                continue;
            }
            assert_ne!(
                CapabilityRegistry::GUI_SHOW_V1,
                1_u64 << bit,
                "gui_show_v1 collides with {name} on bit {bit}"
            );
        }
        assert_eq!(CapabilityRegistry::GUI_SHOW_V1, 1_u64 << gui_bit);
        let paired = [
            ("share_grant_v1", CapabilityRegistry::SHARE_GRANT_V1),
            (
                "predecessor_offer_v1",
                CapabilityRegistry::PREDECESSOR_OFFER_V1,
            ),
            ("peer_evidence_v1", CapabilityRegistry::PEER_EVIDENCE_V1),
            (
                "file_control_ack_v1",
                CapabilityRegistry::FILE_CONTROL_ACK_V1,
            ),
            ("gui_show_v1", CapabilityRegistry::GUI_SHOW_V1),
        ];
        for (name, mask) in paired {
            let bit = registry_bit(&rows, name);
            assert_eq!(mask, 1_u64 << bit, "{name}");
        }
        assert_eq!(registry_bit(&rows, "eviction_handoff_v1"), 4);
        // #1663: key_republish_v1 takes the lowest free bit after
        // join_pending_notice_v1 (bit 11, main): bit 12.
        assert_eq!(registry_bit(&rows, "key_republish_v1"), 12);
        assert_eq!(CapabilityRegistry::KEY_REPUBLISH_V1, 1_u64 << 12);
    }

    /// `CapabilityRegistry`'s bit constants, read from the source so that a
    /// new constant is covered with no edit here.
    fn declared_registry_bits() -> Vec<(u32, String)> {
        let source = include_str!("dm.rs");
        let start = source
            .find("\nimpl CapabilityRegistry {")
            .expect("registry impl");
        let body = &source[start..];
        let body = &body[..body.find("\n}\n").expect("registry impl end")];
        body.split("pub const ")
            .skip(1)
            .filter(|item| !item.starts_with("fn "))
            .map(|item| {
                let (name, rest) = item.split_once(':').expect("constant type");
                let (_, rest) = rest.split_once('=').expect("constant value");
                let (value, _) = rest.split_once(';').expect("constant end");
                let bit = match value.trim() {
                    "1" => 0,
                    shifted => shifted
                        .strip_prefix("1 << ")
                        .and_then(|bit| bit.parse().ok())
                        .unwrap_or_else(|| panic!("{name}: unreadable value {value}")),
                };
                (bit, name.to_ascii_lowercase())
            })
            .collect()
    }

    #[test]
    fn readme_registry_table_matches_the_code_constants() {
        let mut declared = declared_registry_bits();
        declared.sort();
        let code_mask = declared
            .iter()
            .fold(0_u64, |mask, (bit, _)| mask | 1 << bit);
        assert_eq!(
            CapabilityRegistry::current().bits & !code_mask,
            0,
            "the source scan missed an advertised constant"
        );
        let (reserved, mut documented): (Vec<_>, Vec<_>) = canonical_registry_rows()
            .into_iter()
            .map(|(bit, name)| (bit, name.to_string()))
            .partition(|(_, name)| name == "reserved");
        documented.sort();
        assert_eq!(documented, declared, "docs/adr/README.md against src/dm.rs");
        assert_eq!(reserved, [(30, "reserved".to_string())]);
    }

    /// The v0.68.0 rule of each allocated bit, and fail closed above them.
    #[test]
    fn bits_above_29_fail_closed_and_shipped_bits_keep_their_rule() {
        use crate::dm::WithoutAdvert;
        for index in 0..64 {
            let expected = match index {
                0 | 1 | 14 | 33 => WithoutAdvert::HeldObligation,
                28 | 29 => WithoutAdvert::Pending,
                25..=27 | 30..=32 | 34.. => WithoutAdvert::Unavailable,
                _ => WithoutAdvert::Send,
            };
            assert_eq!(
                CapabilityRegistry::without_advert(1 << index),
                expected,
                "bit {index}"
            );
        }
    }

    #[test]
    fn a_future_bit_is_refused_without_an_advert_and_under_a_poisoned_lock() {
        use crate::dm::DmError;
        let recipient = AgentId([9; 32]);
        let machine = MachineId([7; 32]);
        let now = Instant::now();
        let after_ttl = now + Duration::from_secs(ADVERT_CACHE_TTL_SECS + 1);
        let poisoned = CapabilityStore::new();
        let _ = std::panic::catch_unwind(|| {
            let _guard = poisoned.inner.lock().expect("lock for deliberate poison");
            panic!("deliberate poison");
        });
        let supersedes = (CapabilityRegistry::SHARE_GRANT_SUPERSEDES_V1, "held_v1");
        for store in [&CapabilityStore::new(), &poisoned] {
            assert!(matches!(
                store.require_capability_at(&recipient, supersedes, now),
                Err(DmError::RecipientCapabilityPending {
                    capability: "held_v1"
                })
            ));
        }
        for index in [34, 35, 63] {
            let required = (1_u64 << index, "future_v1");
            let store = CapabilityStore::new();
            let unavailable = |store: &CapabilityStore, at| {
                matches!(
                    store.require_capability_at(&recipient, required, at),
                    Err(DmError::RecipientCapabilityUnavailable {
                        capability: "future_v1"
                    })
                )
            };
            assert!(unavailable(&store, now), "bit {index}: no advert");
            assert!(unavailable(&poisoned, now), "bit {index}: poisoned lock");

            let sent_at = now_unix_ms();
            assert!(store.insert(recipient, machine, caps_with(required.0), sent_at));
            store
                .require_capability_at(&recipient, required, now)
                .expect("a current advert with the bit passes");
            assert!(unavailable(&store, after_ttl), "bit {index}: expired");

            let v068 = caps_with((1 << 30) - 1);
            assert!(store.insert(recipient, machine, v068, sent_at + 1));
            assert!(matches!(
                store.require_capability_at(&recipient, required, now),
                Err(DmError::RecipientUpgradeRequired {
                    capability: "future_v1"
                })
            ));
        }
    }

    #[test]
    fn connect_request_bit_needs_both_routes_and_a_verified_advert() {
        use crate::connect_requests::{CONNECT_ACCEPT_DM_PREFIX, CONNECT_REQUEST_DM_PREFIX};
        use crate::dm::DmError;
        let bit = CapabilityRegistry::CONNECT_REQUEST_V1;
        assert!(!CapabilityRegistry::current().supports(bit));
        for one in [CONNECT_REQUEST_DM_PREFIX, CONNECT_ACCEPT_DM_PREFIX] {
            assert!(!CapabilityRegistry::advertised([one]).supports(bit));
        }
        let both = [CONNECT_REQUEST_DM_PREFIX, CONNECT_ACCEPT_DM_PREFIX];
        assert!(CapabilityRegistry::advertised(both).supports(bit));

        let recipient = AgentId([9; 32]);
        let machine = MachineId([7; 32]);
        for payload in both {
            let store = CapabilityStore::new();
            let now = Instant::now();
            let require = |at| store.require_payload_capability_at(&recipient, payload, at);
            let unavailable = |result| {
                matches!(
                    result,
                    Err(DmError::RecipientCapabilityUnavailable {
                        capability: "connect_request_v1"
                    })
                )
            };
            assert!(unavailable(require(now)), "no advert");
            let sent_at = now_unix_ms();
            assert!(store.insert(recipient, machine, caps_with(bit), sent_at));
            require(now).expect("a current advert with the bit");
            let after_ttl = now + Duration::from_secs(ADVERT_CACHE_TTL_SECS + 1);
            assert!(unavailable(require(after_ttl)), "expired advert");
            let v068 = caps_with((1 << 30) - 1);
            assert!(store.insert(recipient, machine, v068, sent_at + 1));
            assert!(matches!(
                require(now),
                Err(DmError::RecipientUpgradeRequired {
                    capability: "connect_request_v1"
                })
            ));
        }
    }

    fn registry_bit(rows: &[(u32, &str)], name: &str) -> u32 {
        rows.iter()
            .find(|(_, row)| *row == name)
            .unwrap_or_else(|| panic!("registry has no {name}"))
            .0
    }

    /// Rows of the canonical ADR 0093 table in `docs/adr/README.md`.
    fn canonical_registry_rows() -> Vec<(u32, &'static str)> {
        let readme = include_str!("../docs/adr/README.md");
        let start = readme
            .find("**ADR 0093 capability registry**")
            .expect("registry heading");
        let body = &readme[start..];
        let end = body.find("\n## ").expect("registry section end");
        let mut rows = Vec::new();
        let mut unallocated_from = None;
        for line in body[..end].lines() {
            let line = line.trim();
            if !line.starts_with('|') {
                continue;
            }
            let mut cols = line.split('|').map(str::trim).filter(|col| !col.is_empty());
            let Some(bit_col) = cols.next() else {
                continue;
            };
            let Some(name_col) = cols.next() else {
                continue;
            };
            if bit_col == "Bit" || bit_col.starts_with('-') {
                continue;
            }
            let name = name_col.trim_matches('`');
            if bit_col.contains('–') || bit_col.contains('-') {
                assert_eq!(name, "unallocated", "{line}");
                let start_bit: u32 = bit_col
                    .split(['–', '-'])
                    .next()
                    .expect("range")
                    .parse()
                    .expect("range start");
                unallocated_from = Some(start_bit);
                continue;
            }
            let bit: u32 = bit_col.parse().expect("bit number");
            rows.push((bit, name));
        }
        let next = rows.iter().map(|(bit, _)| *bit).max().expect("rows") + 1;
        assert_eq!(
            unallocated_from,
            Some(next),
            "the unallocated range must start at the next free bit"
        );
        rows
    }

    #[test]
    fn machine_registry_supports_distinguishes_known_lacking_from_unknown() {
        let store = CapabilityStore::new();
        let machine = MachineId([7; 32]);
        let agent = AgentId([9; 32]);
        // Unknown: no advert at all — ADR 0093 says still send.
        assert_eq!(
            store.machine_registry_supports(&machine, CapabilityRegistry::PEER_EVIDENCE_V1),
            None
        );
        // A current verified advert WITHOUT bit 2 — skip the Hello/Lookup.
        let now = crate::dm_capability::now_unix_ms();
        store.insert(agent, machine, caps_with(0), now);
        assert_eq!(
            store.machine_registry_supports(&machine, CapabilityRegistry::PEER_EVIDENCE_V1),
            Some(false)
        );
        // ... and one WITH bit 2 sends.
        store.insert(
            agent,
            machine,
            caps_with(CapabilityRegistry::PEER_EVIDENCE_V1),
            now + 1,
        );
        assert_eq!(
            store.machine_registry_supports(&machine, CapabilityRegistry::PEER_EVIDENCE_V1),
            Some(true)
        );
        // Other machines stay unknown.
        assert_eq!(
            store.machine_registry_supports(
                &MachineId([8; 32]),
                CapabilityRegistry::PEER_EVIDENCE_V1
            ),
            None
        );
    }
}

#[cfg(test)]
mod owner_rider_capability_tests {
    use super::*;
    use crate::dm::{CapabilityRegistry, DmCapabilities, DmError, OWNER_RIDER_DM_PREFIX};

    #[test]
    fn owner_rider_dm_missing_or_expired_advert_is_pending_and_lacking_bit_is_upgrade_required() {
        let store = CapabilityStore::new();
        let recipient = AgentId([9; 32]);
        let payload = [OWNER_RIDER_DM_PREFIX, br#"{"v":1}"#].concat();
        let now = Instant::now();

        // Empty advert cache -> retryable Pending for OWNER_RIDER_DM_V1.
        assert!(matches!(
            store.require_payload_capability_at(&recipient, &payload, now),
            Err(DmError::RecipientCapabilityPending {
                capability: "owner_rider_dm_v1"
            })
        ));
        // Control: internal carrier bits remain Unavailable on empty cache.
        assert!(matches!(
            store.require_payload_capability_at(
                &recipient,
                crate::wire_v4::WIRE_V4_ENVELOPE_PREFIX,
                now
            ),
            Err(DmError::RecipientCapabilityUnavailable {
                capability: "wire_v4_envelope"
            })
        ));

        // Verified advert with bit 28 passes.
        let t0 = now_unix_ms();
        assert!(store.insert(
            recipient,
            MachineId([7; 32]),
            DmCapabilities::v2_durable_gossip_ready(vec![42; 1184]),
            t0,
        ));
        store
            .require_payload_capability_at(&recipient, &payload, now)
            .expect("advert with owner_rider_dm_v1 bit must pass");

        // Expired advert -> retryable Pending (not terminal Unavailable).
        let after_ttl = now + Duration::from_secs(ADVERT_CACHE_TTL_SECS + 1);
        assert!(matches!(
            store.require_payload_capability_at(&recipient, &payload, after_ttl),
            Err(DmError::RecipientCapabilityPending {
                capability: "owner_rider_dm_v1"
            })
        ));

        // Verified advert lacking bit 28 -> terminal RecipientUpgradeRequired.
        let mut legacy = DmCapabilities::v2_durable_gossip_ready(vec![42; 1184]);
        legacy.application_registry = CapabilityRegistry {
            version: 1,
            bits: CapabilityRegistry::current().bits & !CapabilityRegistry::OWNER_RIDER_DM_V1,
        };
        assert!(store.insert(recipient, MachineId([7; 32]), legacy, t0 + 1));
        assert!(matches!(
            store.require_payload_capability_at(&recipient, &payload, now),
            Err(DmError::RecipientUpgradeRequired {
                capability: "owner_rider_dm_v1"
            })
        ));

        // Poisoned lock -> retryable Pending for OWNER_RIDER_DM_V1, Unavailable for wire_v4.
        let poisoned = CapabilityStore::new();
        let _ = std::panic::catch_unwind(|| {
            let _guard = poisoned.inner.lock().expect("lock for deliberate poison");
            panic!("deliberate poison");
        });
        assert!(matches!(
            poisoned.require_payload_capability_at(&recipient, &payload, now),
            Err(DmError::RecipientCapabilityPending {
                capability: "owner_rider_dm_v1"
            })
        ));
        assert!(matches!(
            poisoned.require_payload_capability_at(
                &recipient,
                crate::wire_v4::WIRE_V4_ENVELOPE_PREFIX,
                now
            ),
            Err(DmError::RecipientCapabilityUnavailable {
                capability: "wire_v4_envelope"
            })
        ));
    }
}

#[cfg(test)]
mod typing_capability_tests {
    use super::*;
    use crate::dm::{CapabilityRegistry, DmCapabilities, DmError};

    /// #2879: bit 32 fails closed for an unknown recipient, an expired advert
    /// and a poisoned lock. A v0.68 advert (bits 0-29) is refused as well.
    #[test]
    fn typing_bit_32_fails_closed_without_a_current_advert() {
        assert_eq!(CapabilityRegistry::TYPING_INDICATORS_V1, 1 << 32);
        assert!(CapabilityRegistry::current().supports(CapabilityRegistry::TYPING_INDICATORS_V1));

        let store = CapabilityStore::new();
        let recipient = AgentId([32; 32]);
        let machine = MachineId([7; 32]);
        let payload = crate::typing::encode_typing(true);
        let now = Instant::now();
        let unavailable = |store: &CapabilityStore, at| {
            matches!(
                store.require_payload_capability_at(&recipient, &payload, at),
                Err(DmError::RecipientCapabilityUnavailable {
                    capability: "typing_indicators_v1"
                })
            )
        };
        assert!(unavailable(&store, now), "no advert");

        let sent_at = now_unix_ms();
        let ready = DmCapabilities::v2_durable_gossip_ready(vec![42; 1184]);
        assert!(store.insert(recipient, machine, ready.clone(), sent_at));
        store
            .require_payload_capability_at(&recipient, &payload, now)
            .expect("a v0.69 advert passes");
        assert!(
            unavailable(&store, now + Duration::from_secs(ADVERT_CACHE_TTL_SECS + 1)),
            "expired advert"
        );

        let mut v068 = ready;
        v068.application_registry = CapabilityRegistry {
            version: 1,
            bits: (1 << 30) - 1,
        };
        assert!(store.insert(recipient, machine, v068, sent_at + 1));
        assert!(matches!(
            store.require_payload_capability_at(&recipient, &payload, now),
            Err(DmError::RecipientUpgradeRequired {
                capability: "typing_indicators_v1"
            })
        ));

        let poisoned = CapabilityStore::new();
        let _ = std::panic::catch_unwind(|| {
            let _guard = poisoned.inner.lock().expect("lock for deliberate poison");
            panic!("deliberate poison");
        });
        assert!(unavailable(&poisoned, now), "poisoned lock");
    }
}

#[cfg(test)]
mod cert_disclosure_capability_tests {
    use super::*;
    use crate::dm::{CapabilityRegistry, DmCapabilities, DmError};
    use x0x_identity::cert_disclosure::CERT_DISCLOSURE_V1_PREFIX;

    /// #2477: the disclosure follows the strict owner-rider rule. Unknown,
    /// expired or poisoned advert state is a retryable
    /// `RecipientCapabilityPending`; a current verified advert without bit
    /// 29 is the terminal `RecipientUpgradeRequired`; one with bit 29 passes.
    #[test]
    fn cert_disclosure_missing_or_expired_advert_is_pending_and_lacking_bit_is_upgrade_required() {
        let store = CapabilityStore::new();
        let recipient = AgentId([19; 32]);
        let payload = [CERT_DISCLOSURE_V1_PREFIX, &[0u8; 8]].concat();
        let now = Instant::now();
        let pending = |r: Result<(), DmError>| {
            matches!(
                r,
                Err(DmError::RecipientCapabilityPending {
                    capability: "cert_disclosure_v1"
                })
            )
        };

        // Unknown recipient (empty advert cache) -> Pending.
        assert!(pending(
            store.require_payload_capability_at(&recipient, &payload, now)
        ));

        // Current verified advert with bit 29 passes.
        let t0 = now_unix_ms();
        let mut ready = DmCapabilities::v2_durable_gossip_ready(vec![42; 1184]);
        ready.application_registry = CapabilityRegistry {
            version: 1,
            bits: CapabilityRegistry::current().bits | CapabilityRegistry::CERT_DISCLOSURE_V1,
        };
        assert!(store.insert(recipient, MachineId([7; 32]), ready, t0));
        store
            .require_payload_capability_at(&recipient, &payload, now)
            .expect("advert with cert_disclosure_v1 bit must pass");

        // Expired advert -> Pending.
        let after_ttl = now + Duration::from_secs(ADVERT_CACHE_TTL_SECS + 1);
        assert!(pending(
            store.require_payload_capability_at(&recipient, &payload, after_ttl)
        ));

        // Current verified advert lacking bit 29 -> UpgradeRequired.
        let legacy = DmCapabilities::v2_durable_gossip_ready(vec![42; 1184]);
        assert!(!legacy
            .application_registry
            .supports(CapabilityRegistry::CERT_DISCLOSURE_V1));
        assert!(store.insert(recipient, MachineId([7; 32]), legacy, t0 + 1));
        assert!(matches!(
            store.require_payload_capability_at(&recipient, &payload, now),
            Err(DmError::RecipientUpgradeRequired {
                capability: "cert_disclosure_v1"
            })
        ));

        // Poisoned lock -> Pending.
        let poisoned = CapabilityStore::new();
        let _ = std::panic::catch_unwind(|| {
            let _guard = poisoned.inner.lock().expect("lock for deliberate poison");
            panic!("deliberate poison");
        });
        assert!(pending(
            poisoned.require_payload_capability_at(&recipient, &payload, now)
        ));
    }
}

#[cfg(test)]
mod targeted_negative_cache_tests {
    use super::*;

    fn agent(byte: u8) -> AgentId {
        AgentId([byte; 32])
    }

    #[test]
    fn negative_cache_suppresses_within_backoff_and_escalates_exponentially_to_cap() {
        let store = CapabilityStore::new();
        let target = agent(0xA1);
        let mut now = store.negative_cache_origin();

        assert!(
            store
                .check_targeted_request_suppressed_at(
                    &target,
                    TargetedRequestPurpose::Requirement,
                    now
                )
                .is_none(),
            "unknown target is not suppressed"
        );

        let expected_secs = [30_u64, 60, 120, 240, 480, 900, 900, 900];
        let mut expected_hits = 0_u64;
        for (idx, &secs) in expected_secs.iter().enumerate() {
            let backoff = store.record_targeted_request_no_reply_at(
                &target,
                TargetedRequestPurpose::Requirement,
                now,
            );
            assert_eq!(
                backoff,
                Duration::from_secs(secs),
                "miss {} must back off for {secs}s",
                idx + 1
            );

            // Suppressed immediately and just before the window closes.
            let rem_start = store
                .check_targeted_request_suppressed_at(
                    &target,
                    TargetedRequestPurpose::Requirement,
                    now + Duration::from_secs(1),
                )
                .expect("suppressed inside backoff window");
            assert_eq!(rem_start, Duration::from_secs(secs - 1));
            expected_hits += 1;

            let rem_near_end = store
                .check_targeted_request_suppressed_at(
                    &target,
                    TargetedRequestPurpose::Requirement,
                    now + Duration::from_secs(secs - 1),
                )
                .expect("still suppressed 1s before expiry");
            assert_eq!(rem_near_end, Duration::from_secs(1));
            expected_hits += 1;

            // Allowed once the backoff window elapses.
            now += Duration::from_secs(secs);
            assert!(
                store
                    .check_targeted_request_suppressed_at(
                        &target,
                        TargetedRequestPurpose::Requirement,
                        now
                    )
                    .is_none(),
                "probe must be allowed once {secs}s backoff elapses"
            );
        }

        // Addressability uses a shorter bounded cap (15s -> 30s -> 60s).
        let addr_target = agent(0xA2);
        let mut addr_now = store.negative_cache_origin();
        for expected in [15_u64, 30, 60, 60] {
            let backoff = store.record_targeted_request_no_reply_at(
                &addr_target,
                TargetedRequestPurpose::Addressability,
                addr_now,
            );
            assert_eq!(backoff, Duration::from_secs(expected));
            addr_now += Duration::from_secs(expected);
        }

        let stats = store.targeted_request_negative_cache_stats();
        assert_eq!(stats.neg_cache_hits, expected_hits);
        assert_eq!(stats.misses_recorded, expected_secs.len() as u64 + 4);
        assert_eq!(stats.clears, 0);
        assert_eq!(stats.evictions, 0);
        assert_eq!(stats.active_entries, 2);

        // Saturating arithmetic guard against extreme miss counts.
        assert_eq!(
            targeted_negative_backoff_for_misses(TargetedRequestPurpose::Requirement, u32::MAX),
            TARGETED_NEG_CACHE_MAX_BACKOFF
        );
        assert_eq!(
            targeted_negative_backoff_for_misses(TargetedRequestPurpose::Addressability, u32::MAX),
            TARGETED_NEG_CACHE_ADDRESSABILITY_MAX_BACKOFF
        );
    }

    #[test]
    fn negative_cache_preserves_1776_purpose_asymmetry_and_bounds_addressability_inheritance() {
        let store = CapabilityStore::new();
        let target = agent(0xA7);
        let t0 = store.negative_cache_origin();

        // An Addressability miss must NEVER suppress a Requirement refresh (#1776).
        assert_eq!(
            store.record_targeted_request_no_reply_at(
                &target,
                TargetedRequestPurpose::Addressability,
                t0,
            ),
            Duration::from_secs(15)
        );
        assert!(store
            .check_targeted_request_suppressed_at(
                &target,
                TargetedRequestPurpose::Addressability,
                t0 + Duration::from_secs(1),
            )
            .is_some());
        assert!(
            store
                .check_targeted_request_suppressed_at(
                    &target,
                    TargetedRequestPurpose::Requirement,
                    t0 + Duration::from_secs(1),
                )
                .is_none(),
            "addressability miss must never suppress a strict requirement refresh"
        );

        // Concurrent Addressability + Requirement misses keep independent miss counts.
        assert_eq!(
            store.record_targeted_request_no_reply_at(
                &target,
                TargetedRequestPurpose::Requirement,
                t0 + Duration::from_secs(1),
            ),
            TARGETED_NEG_CACHE_INITIAL_BACKOFF
        );

        // Escalate Requirement to a 15m backoff.
        let mut req_now = t0 + Duration::from_secs(31);
        for _ in 0..5 {
            let b = store.record_targeted_request_no_reply_at(
                &target,
                TargetedRequestPurpose::Requirement,
                req_now,
            );
            req_now += b;
        }
        let last_req_at = req_now;
        assert_eq!(
            store.record_targeted_request_no_reply_at(
                &target,
                TargetedRequestPurpose::Requirement,
                last_req_at,
            ),
            TARGETED_NEG_CACHE_MAX_BACKOFF
        );

        // Inside the 60s cap from the Requirement miss, Addressability honours it.
        let rem = store
            .check_targeted_request_suppressed_at(
                &target,
                TargetedRequestPurpose::Addressability,
                last_req_at + Duration::from_secs(10),
            )
            .expect("recent Requirement miss covers Addressability");
        assert_eq!(rem, Duration::from_secs(50));

        // Past 60s, Addressability is no longer starved by the 15m Requirement backoff.
        assert!(
            store
                .check_targeted_request_suppressed_at(
                    &target,
                    TargetedRequestPurpose::Addressability,
                    last_req_at + Duration::from_secs(61),
                )
                .is_none(),
            "Addressability must not be starved past its 60s cap by a 15m Requirement backoff"
        );
        assert!(
            store
                .check_targeted_request_suppressed_at(
                    &target,
                    TargetedRequestPurpose::Requirement,
                    last_req_at + Duration::from_secs(61),
                )
                .is_some(),
            "Requirement itself remains suppressed for its full 15m window"
        );
    }

    #[test]
    fn negative_cache_decays_stale_misses_and_sweeps_stale_entries_before_lru() {
        let store = CapabilityStore::with_negative_cache_max_entries(2);
        let t0 = store.negative_cache_origin();
        let (stale_a, active_b, fresh_c) = (agent(0x11), agent(0x12), agent(0x13));

        // Escalate stale_a to 240s, then let it sit idle past backoff_until + max_backoff.
        let mut t = t0;
        for expected in [30_u64, 60, 120, 240] {
            assert_eq!(
                store.record_targeted_request_no_reply_at(
                    &stale_a,
                    TargetedRequestPurpose::Requirement,
                    t,
                ),
                Duration::from_secs(expected)
            );
            t += Duration::from_secs(expected);
        }
        // Without capacity pressure, a miss after backoff_until + MAX_BACKOFF decays to 30s.
        let decayed_at = t + TARGETED_NEG_CACHE_MAX_BACKOFF;
        assert_eq!(
            store.record_targeted_request_no_reply_at(
                &stale_a,
                TargetedRequestPurpose::Requirement,
                decayed_at,
            ),
            TARGETED_NEG_CACHE_INITIAL_BACKOFF,
            "stale miss history must decay back to 30s"
        );

        // Now exercise the stale-entry retain() sweep path at capacity:
        // stale_a expires at decayed_at + 30s and becomes stale at decayed_at + 30s + 15m.
        let active_at = decayed_at + Duration::from_secs(30) + TARGETED_NEG_CACHE_MAX_BACKOFF;
        store.record_targeted_request_no_reply_at(
            &active_b,
            TargetedRequestPurpose::Requirement,
            active_at,
        );
        assert_eq!(
            store.targeted_request_negative_cache_stats().active_entries,
            2
        );

        // Inserting fresh_c at capacity must sweep stale_a via retain() and keep active_b.
        store.record_targeted_request_no_reply_at(
            &fresh_c,
            TargetedRequestPurpose::Requirement,
            active_at + Duration::from_secs(1),
        );
        let stats = store.targeted_request_negative_cache_stats();
        assert_eq!(stats.active_entries, 2);
        assert_eq!(stats.evictions, 1);
        assert!(store
            .check_targeted_request_suppressed_at(
                &active_b,
                TargetedRequestPurpose::Requirement,
                active_at + Duration::from_secs(2),
            )
            .is_some());
        assert!(store
            .check_targeted_request_suppressed_at(
                &fresh_c,
                TargetedRequestPurpose::Requirement,
                active_at + Duration::from_secs(2),
            )
            .is_some());
    }

    #[test]
    fn negative_cache_respects_max_capacity_with_lru_eviction() {
        let store = CapabilityStore::with_negative_cache_max_entries(3);
        let t0 = store.negative_cache_origin();
        let (a, b, c, d) = (agent(1), agent(2), agent(3), agent(4));

        store.record_targeted_request_no_reply_at(&a, TargetedRequestPurpose::Requirement, t0);
        store.record_targeted_request_no_reply_at(&b, TargetedRequestPurpose::Requirement, t0);
        store.record_targeted_request_no_reply_at(&c, TargetedRequestPurpose::Requirement, t0);
        assert_eq!(
            store.targeted_request_negative_cache_stats().active_entries,
            3
        );

        // Touch A so B becomes the least-recently-used entry.
        assert!(store
            .check_targeted_request_suppressed_at(
                &a,
                TargetedRequestPurpose::Requirement,
                t0 + Duration::from_secs(1),
            )
            .is_some());

        // Inserting D must evict B (LRU) and keep total entries bounded at 3.
        store.record_targeted_request_no_reply_at(
            &d,
            TargetedRequestPurpose::Requirement,
            t0 + Duration::from_secs(2),
        );
        let stats = store.targeted_request_negative_cache_stats();
        assert_eq!(stats.active_entries, 3);
        assert_eq!(stats.evictions, 1);
        assert!(
            store
                .check_targeted_request_suppressed_at(
                    &b,
                    TargetedRequestPurpose::Requirement,
                    t0 + Duration::from_secs(3),
                )
                .is_none(),
            "LRU target B must have been evicted"
        );
        for kept in [a, c, d] {
            assert!(
                store
                    .check_targeted_request_suppressed_at(
                        &kept,
                        TargetedRequestPurpose::Requirement,
                        t0 + Duration::from_secs(3),
                    )
                    .is_some(),
                "non-LRU target must remain cached"
            );
        }

        // Flooding distinct targets never grows memory past max_entries.
        for i in 10..40_u8 {
            store.record_targeted_request_no_reply_at(
                &agent(i),
                TargetedRequestPurpose::Requirement,
                t0 + Duration::from_secs(4),
            );
            assert!(
                store.targeted_request_negative_cache_stats().active_entries <= 3,
                "negative cache must never exceed its configured capacity"
            );
        }
        assert_eq!(store.targeted_request_negative_cache_stats().evictions, 31);
    }

    #[test]
    fn negative_cache_clears_immediately_on_valid_capability_response_and_resets_backoff() {
        let store = CapabilityStore::new();
        let target = agent(0xB2);
        let machine = MachineId([0xC3; 32]);
        let mut now = store.negative_cache_origin();

        // Escalate through 4 consecutive misses -> 240s backoff.
        for expected in [30_u64, 60, 120, 240] {
            assert_eq!(
                store.record_targeted_request_no_reply_at(
                    &target,
                    TargetedRequestPurpose::Requirement,
                    now,
                ),
                Duration::from_secs(expected)
            );
            now += Duration::from_secs(expected);
        }
        let mid_window = now - Duration::from_secs(200);
        assert!(store
            .check_targeted_request_suppressed_at(
                &target,
                TargetedRequestPurpose::Requirement,
                mid_window,
            )
            .is_some());

        // Zero machine_id must NOT clear the negative cache or advance verified_response_stamp.
        let advert_ts = now_unix_ms();
        let stamp_before_zero = store.verified_response_stamp(&target);
        assert!(store.insert(
            target,
            MachineId([0; 32]),
            DmCapabilities::v2_durable_gossip_ready(vec![7; 1184]),
            advert_ts,
        ));
        assert_eq!(store.verified_response_stamp(&target), stamp_before_zero);
        assert!(
            store
                .check_targeted_request_suppressed_at(
                    &target,
                    TargetedRequestPurpose::Requirement,
                    mid_window,
                )
                .is_some(),
            "zero machine_id advert must not clear negative cache"
        );

        // A valid verified capability response with a real machine clears immediately.
        let newer_ts = advert_ts + 1;
        assert!(store.insert(
            target,
            machine,
            DmCapabilities::v2_durable_gossip_ready(vec![7; 1184]),
            newer_ts,
        ));
        assert!(store.verified_response_stamp(&target).0 > stamp_before_zero.0);
        assert!(
            store
                .check_targeted_request_suppressed_at(
                    &target,
                    TargetedRequestPurpose::Requirement,
                    mid_window,
                )
                .is_none(),
            "negative entry must clear immediately upon valid capability response"
        );
        let after_clear = store.targeted_request_negative_cache_stats();
        assert_eq!(after_clear.clears, 1);
        assert_eq!(after_clear.active_entries, 0);

        // Next miss starts back at the initial 30s backoff (not 480s).
        assert_eq!(
            store.record_targeted_request_no_reply_at(
                &target,
                TargetedRequestPurpose::Requirement,
                mid_window,
            ),
            TARGETED_NEG_CACHE_INITIAL_BACKOFF
        );

        // A stale/replayed advert (same or older timestamp) must NOT clear it.
        assert!(!store.insert(
            target,
            machine,
            DmCapabilities::v2_durable_gossip_ready(vec![7; 1184]),
            newer_ts,
        ));
        assert!(
            store
                .check_targeted_request_suppressed_at(
                    &target,
                    TargetedRequestPurpose::Requirement,
                    mid_window + Duration::from_secs(1),
                )
                .is_some(),
            "replayed stale advert must not clear negative cache"
        );
    }

    #[test]
    fn negative_cache_clears_on_direct_clear_digest_extension_and_clear_all() {
        let store = CapabilityStore::new();
        let (target_a, target_b) = (agent(0xD1), agent(0xD2));
        let t0 = store.negative_cache_origin();

        store.record_targeted_request_no_reply_at(
            &target_a,
            TargetedRequestPurpose::Requirement,
            t0,
        );
        store.record_targeted_request_no_reply_at(
            &target_a,
            TargetedRequestPurpose::Addressability,
            t0,
        );
        // Target B is unaffected by target A's negative entry.
        assert!(store
            .check_targeted_request_suppressed_at(
                &target_b,
                TargetedRequestPurpose::Requirement,
                t0 + Duration::from_secs(1),
            )
            .is_none());
        assert!(store
            .check_targeted_request_suppressed_at(
                &target_a,
                TargetedRequestPurpose::Requirement,
                t0 + Duration::from_secs(1),
            )
            .is_some());

        // Direct clear removes both purposes for target A immediately.
        assert!(store.clear_targeted_request_negative_cache(&target_a));
        assert!(!store.clear_targeted_request_negative_cache(&target_a));
        assert!(store
            .check_targeted_request_suppressed_at(
                &target_a,
                TargetedRequestPurpose::Requirement,
                t0 + Duration::from_secs(2),
            )
            .is_none());
        assert!(store
            .check_targeted_request_suppressed_at(
                &target_a,
                TargetedRequestPurpose::Addressability,
                t0 + Duration::from_secs(2),
            )
            .is_none());

        // Verified digest extension from target B clears target B immediately.
        store.record_targeted_request_no_reply_at(
            &target_b,
            TargetedRequestPurpose::Requirement,
            t0,
        );
        let stamp_before = store.verified_response_stamp(&target_b);
        assert!(store.apply_digest_extension(target_b, MachineId([0xE4; 32]), true, now_unix_ms()));
        assert!(store.verified_response_stamp(&target_b).1 > stamp_before.1);
        assert!(store
            .check_targeted_request_suppressed_at(
                &target_b,
                TargetedRequestPurpose::Requirement,
                t0 + Duration::from_secs(2),
            )
            .is_none());

        // clear_all clears every tracked target on local network recovery.
        store.record_targeted_request_no_reply_at(
            &target_a,
            TargetedRequestPurpose::Requirement,
            t0 + Duration::from_secs(3),
        );
        store.record_targeted_request_no_reply_at(
            &target_b,
            TargetedRequestPurpose::Addressability,
            t0 + Duration::from_secs(3),
        );
        assert_eq!(store.clear_all_targeted_request_negative_cache(), 2);
        assert_eq!(
            store.targeted_request_negative_cache_stats().active_entries,
            0
        );
        assert_eq!(store.targeted_request_negative_cache_stats().clears, 5);
    }
}
