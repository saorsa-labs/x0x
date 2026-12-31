//! Pure-PQC V4 single-origin envelope (`X0XV4E`) and self-contained terminal
//! Merkle-batched envelope (`X0XV4B`) for Wave 4 (`#2188`, `A07`, `A15`).
//!
//! All signatures are 100% FIPS 204 ML-DSA-65 (no classical fallback) keyed by
//! 32-byte `AgentId` reference (no embedded 1,952 B public key on the wire).
//! Framing obeys ADR 0085 exact-body-consumption: trailing bytes are rejected.
//!
//! `V4BatchEnvelope` (`X0XV4B`) is **terminal-only**: valid strictly on
//! peer-verified targeted/catch-up streams, applied locally, and never
//! forwarded or re-emitted as bare items. Each verified item exposes the exact
//! same content-bound `msg_id = v4_content_msg_id(topic_id, payload)` as a
//! single-signed `V4Envelope` so batched items cross-dedupe against single
//! twins in the receiver's duplicate/replay cache.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Read, Write};
use std::sync::Mutex;

use ant_quic::crypto::raw_public_keys::pqc::{
    sign_with_ml_dsa, verify_with_ml_dsa, MlDsaSignature,
};
use ant_quic::MlDsaPublicKey;
use flate2::{read::DeflateDecoder, write::DeflateEncoder, Compression};
use serde::{Deserialize, Serialize};

use crate::gossip::group_delivery::PushAdmission;
use crate::identity::{AgentId, AgentKeypair};

/// Wire prefix for a single-origin Pure-PQC V4 envelope (capability bit 25).
pub const WIRE_V4_ENVELOPE_PREFIX: &[u8] = b"X0XV4E";

/// Wire prefix for a self-contained terminal Merkle-batched V4 envelope
/// (capability bit 25).
pub const WIRE_V4_BATCH_PREFIX: &[u8] = b"X0XV4B";

/// Current V4 wire format version byte.
pub const WIRE_V4_VERSION: u8 = 4;

/// Maximum serialized wire size of a single `V4Envelope` frame (2 MiB).
pub const MAX_V4_ENVELOPE_WIRE_BYTES: usize = 2 * 1024 * 1024;

/// Maximum serialized wire size of a `V4BatchEnvelope` frame (4 MiB).
pub const MAX_V4_BATCH_WIRE_BYTES: usize = 4 * 1024 * 1024;

/// Maximum decompressed payload size for a single envelope or batch item (1 MiB).
pub const MAX_V4_PAYLOAD_BYTES: usize = 1024 * 1024;

/// Maximum aggregate decompressed payload size across all items in one batch (4 MiB).
pub const MAX_V4_BATCH_DECOMPRESSED_BYTES: usize = 4 * 1024 * 1024;

/// Hard cap on item count inside a single `V4BatchEnvelope`.
pub const MAX_V4_BATCH_ITEMS: usize = 64;

/// Default freshness window (`±300 s`) for origin timestamps.
pub const DEFAULT_V4_MAX_CLOCK_SKEW_SECS: u64 = 300;

/// Default maximum entries retained in [`WireV4DedupeCache`].
pub const DEFAULT_V4_DEDUPE_CAPACITY: usize = 16_384;

/// Default TTL (`900 s` / 15 minutes) for entries in [`WireV4DedupeCache`].
pub const DEFAULT_V4_DEDUPE_TTL_SECS: u64 = 900;

/// Minimum payload length before attempting selective compression.
const COMPRESSION_MIN_BYTES: usize = 256;

/// Minimum savings required to emit a compressed payload instead of raw bytes.
const COMPRESSION_MIN_SAVINGS_BYTES: usize = 8;

/// Exact ML-DSA-65 signature length (FIPS 204).
const ML_DSA_65_SIG_BYTES: usize = 3_309;

const ENVELOPE_SIG_DOMAIN: &[u8] = b"x0x.envelope.v4";
const BATCH_LEAF_DOMAIN: &[u8] = b"x0x.batch.v4.leaf";
const BATCH_NODE_DOMAIN: &[u8] = b"x0x.batch.v4.node";
const BATCH_ROOT_DOMAIN: &[u8] = b"x0x.batch.v4.root";
const CONTENT_MSG_ID_DOMAIN: &[u8] = b"x0x.v4.msg-id";

/// Explicit payload encoding tag inside V4 envelopes and batch items.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum PayloadEncoding {
    /// Uncompressed canonical payload bytes.
    Raw = 0,
    /// Raw RFC 1951 Deflate compressed payload bytes (selective, pre-signing).
    Deflate = 1,
}

impl PayloadEncoding {
    /// Canonical 1-byte wire tag covered by the ML-DSA-65 signature.
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Raw => 0,
            Self::Deflate => 1,
        }
    }
}

/// Errors produced while encoding, decoding, or verifying V4 envelopes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WireV4Error {
    /// Wire frame does not start with the expected 6-byte prefix.
    #[error("missing or mismatched V4 wire prefix")]
    BadPrefix,
    /// Wire frame exceeds the hard byte cap.
    #[error("V4 wire frame exceeds size limit ({size} > {limit})")]
    FrameTooLarge {
        /// Observed byte length.
        size: usize,
        /// Configured hard limit.
        limit: usize,
    },
    /// Postcard body failed to decode.
    #[error("invalid postcard body in V4 frame")]
    InvalidBody,
    /// Trailing bytes remained after the postcard body (ADR 0085).
    #[error("trailing bytes ({count}) after V4 postcard body")]
    TrailingBytes {
        /// Number of unexpected trailing bytes.
        count: usize,
    },
    /// Envelope or batch header carries an unsupported version byte.
    #[error("unsupported V4 version: {0}")]
    UnsupportedVersion(u8),
    /// Batch item count is zero, exceeds [`MAX_V4_BATCH_ITEMS`], or does not
    /// match `items.len()`.
    #[error("invalid V4 batch item count: header={header_count}, actual={actual_len}")]
    InvalidBatchCount {
        /// Count declared in the header.
        header_count: u16,
        /// Actual items decoded.
        actual_len: usize,
    },
    /// Decompressed payload or aggregate batch size exceeds the hard cap.
    #[error("V4 payload exceeds maximum allowed size ({limit} bytes)")]
    PayloadTooLarge {
        /// Hard byte ceiling.
        limit: usize,
    },
    /// Compressed payload failed to decompress cleanly.
    #[error("V4 payload decompression failed")]
    DecompressionFailed,
    /// Signature bytes have wrong length or fail ML-DSA-65 verification.
    #[error("V4 ML-DSA-65 signature verification failed")]
    BadSignature,
    /// Signing failed locally.
    #[error("V4 ML-DSA-65 signing failed")]
    SigningFailed,
    /// Caller could not resolve an ML-DSA-65 public key matching `agent_id`.
    #[error("unknown or mismatched signer AgentId")]
    UnknownSigner,
    /// Origin or batch timestamp falls outside the permitted freshness window.
    #[error("V4 timestamp {timestamp_secs} outside freshness window around {now_secs} (±{max_skew_secs}s)")]
    StaleTimestamp {
        /// Timestamp embedded in the frame or item.
        timestamp_secs: u64,
        /// Verifier's current Unix timestamp.
        now_secs: u64,
        /// Maximum allowed skew in seconds.
        max_skew_secs: u64,
    },
    /// Single-origin envelope signer is revoked at apply time.
    #[error("V4 envelope signer is revoked")]
    SignerRevoked,
    /// Transport layer did not authenticate the direct-message carrier.
    #[error("unverified DM transport for V4 frame")]
    UnverifiedTransport,
    /// Inner V4 `agent_id` does not match the authenticated DM sender.
    #[error("V4 signer AgentId does not match authenticated DM sender")]
    SenderMismatch,
    /// Local gossip runtime is not ready to deliver verified items.
    #[error("local gossip runtime unavailable for V4 terminal delivery")]
    GossipRuntimeUnavailable,
}

/// Deterministic content-bound message ID shared by single-signed [`V4Envelope`]
/// frames and [`V4BatchEnvelope`] items so batched catch-up items cross-dedupe
/// against single-signed twins.
#[must_use]
pub fn v4_content_msg_id(topic_id: &[u8; 32], canonical_payload: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(CONTENT_MSG_ID_DOMAIN);
    hasher.update(topic_id);
    hasher.update(canonical_payload);
    *hasher.finalize().as_bytes()
}

fn select_payload_encoding(canonical_payload: &[u8]) -> (PayloadEncoding, Vec<u8>) {
    if canonical_payload.len() < COMPRESSION_MIN_BYTES {
        return (PayloadEncoding::Raw, canonical_payload.to_vec());
    }
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::fast());
    if encoder.write_all(canonical_payload).is_ok() {
        if let Ok(compressed) = encoder.finish() {
            if compressed
                .len()
                .saturating_add(COMPRESSION_MIN_SAVINGS_BYTES)
                < canonical_payload.len()
            {
                return (PayloadEncoding::Deflate, compressed);
            }
        }
    }
    (PayloadEncoding::Raw, canonical_payload.to_vec())
}

fn decode_payload_bounded(
    encoding: PayloadEncoding,
    wire_payload: &[u8],
    max_bytes: usize,
) -> Result<Vec<u8>, WireV4Error> {
    match encoding {
        PayloadEncoding::Raw => {
            if wire_payload.len() > max_bytes {
                return Err(WireV4Error::PayloadTooLarge { limit: max_bytes });
            }
            Ok(wire_payload.to_vec())
        }
        PayloadEncoding::Deflate => {
            let mut decoder = DeflateDecoder::new(wire_payload);
            let mut out = Vec::new();
            let cap = u64::try_from(max_bytes)
                .unwrap_or(u64::MAX)
                .saturating_add(1);
            decoder
                .by_ref()
                .take(cap)
                .read_to_end(&mut out)
                .map_err(|_| WireV4Error::DecompressionFailed)?;
            if out.len() > max_bytes {
                return Err(WireV4Error::PayloadTooLarge { limit: max_bytes });
            }
            if usize::try_from(decoder.total_in()).ok() != Some(wire_payload.len()) {
                return Err(WireV4Error::DecompressionFailed);
            }
            Ok(out)
        }
    }
}

fn check_freshness(
    timestamp_secs: u64,
    now_secs: u64,
    max_skew_secs: u64,
) -> Result<(), WireV4Error> {
    if timestamp_secs.abs_diff(now_secs) > max_skew_secs {
        return Err(WireV4Error::StaleTimestamp {
            timestamp_secs,
            now_secs,
            max_skew_secs,
        });
    }
    Ok(())
}

fn envelope_signable_bytes(
    version: u8,
    agent_id: &[u8; 32],
    topic_id: &[u8; 32],
    created_at_secs: u64,
    encoding: PayloadEncoding,
    canonical_payload: &[u8],
    wire_payload: &[u8],
) -> Vec<u8> {
    let canonical_hash = blake3::hash(canonical_payload);
    let wire_hash = blake3::hash(wire_payload);
    let mut out = Vec::with_capacity(ENVELOPE_SIG_DOMAIN.len() + 1 + 32 + 32 + 8 + 1 + 32 + 32);
    out.extend_from_slice(ENVELOPE_SIG_DOMAIN);
    out.push(version);
    out.extend_from_slice(agent_id);
    out.extend_from_slice(topic_id);
    out.extend_from_slice(&created_at_secs.to_le_bytes());
    out.push(encoding.to_u8());
    out.extend_from_slice(canonical_hash.as_bytes());
    out.extend_from_slice(wire_hash.as_bytes());
    out
}

fn batch_leaf_hash(
    topic_id: &[u8; 32],
    item_created_at_secs: u64,
    encoding: PayloadEncoding,
    canonical_payload: &[u8],
    wire_payload: &[u8],
) -> [u8; 32] {
    let canonical_hash = blake3::hash(canonical_payload);
    let wire_hash = blake3::hash(wire_payload);
    let mut hasher = blake3::Hasher::new();
    hasher.update(BATCH_LEAF_DOMAIN);
    hasher.update(topic_id);
    hasher.update(&item_created_at_secs.to_le_bytes());
    hasher.update(&[encoding.to_u8()]);
    hasher.update(canonical_hash.as_bytes());
    hasher.update(wire_hash.as_bytes());
    *hasher.finalize().as_bytes()
}

fn compute_merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return *blake3::hash(BATCH_NODE_DOMAIN).as_bytes();
    }
    let mut level: Vec<[u8; 32]> = leaves.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut iter = level.into_iter();
        while let Some(left) = iter.next() {
            if let Some(right) = iter.next() {
                let mut hasher = blake3::Hasher::new();
                hasher.update(BATCH_NODE_DOMAIN);
                hasher.update(&left);
                hasher.update(&right);
                next.push(*hasher.finalize().as_bytes());
            } else {
                next.push(left);
            }
        }
        level = next;
    }
    level[0]
}

fn batch_root_signable_bytes(
    version: u8,
    agent_id: &[u8; 32],
    batch_created_at_secs: u64,
    count: u16,
    merkle_root: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(BATCH_ROOT_DOMAIN.len() + 1 + 32 + 8 + 2 + 32);
    out.extend_from_slice(BATCH_ROOT_DOMAIN);
    out.push(version);
    out.extend_from_slice(agent_id);
    out.extend_from_slice(&batch_created_at_secs.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(merkle_root);
    out
}

/// Single-origin Pure-PQC V4 envelope (`X0XV4E`).
///
/// Carries a 32-byte `AgentId` key reference, 32-byte `TopicId`, origin
/// timestamp, explicit payload encoding tag, binary payload, and exactly one
/// FIPS 204 ML-DSA-65 origin signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct V4Envelope {
    /// Wire format version (must be [`WIRE_V4_VERSION`]).
    pub version: u8,
    /// Author's 32-byte `AgentId` key reference.
    pub agent_id: [u8; 32],
    /// 32-byte `TopicId` (never plaintext private group names).
    pub topic_id: [u8; 32],
    /// Origin Unix timestamp in seconds.
    pub created_at_secs: u64,
    /// Payload encoding tag (`Raw` or `Deflate`).
    pub encoding: PayloadEncoding,
    /// Raw or selectively compressed payload bytes.
    pub payload: Vec<u8>,
    /// Single ML-DSA-65 signature (3,309 bytes) by `agent_id`.
    pub signature: Vec<u8>,
}

/// Verified, decompressed output of [`V4Envelope::verify`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedV4Envelope {
    /// Verified author `AgentId`.
    pub agent_id: AgentId,
    /// 32-byte `TopicId`.
    pub topic_id: [u8; 32],
    /// Origin Unix timestamp in seconds.
    pub created_at_secs: u64,
    /// Content-bound dedupe ID (`v4_content_msg_id(&topic_id, &payload)`).
    pub msg_id: [u8; 32],
    /// Canonical uncompressed payload bytes.
    pub payload: Vec<u8>,
}

impl V4Envelope {
    /// Sign a canonical payload into a Pure-PQC [`V4Envelope`], applying
    /// selective lossless compression before signing when it saves bytes.
    pub fn seal(
        keypair: &AgentKeypair,
        topic_id: [u8; 32],
        created_at_secs: u64,
        canonical_payload: &[u8],
    ) -> Result<Self, WireV4Error> {
        if canonical_payload.len() > MAX_V4_PAYLOAD_BYTES {
            return Err(WireV4Error::PayloadTooLarge {
                limit: MAX_V4_PAYLOAD_BYTES,
            });
        }
        let agent_id = keypair.agent_id().0;
        let (encoding, wire_payload) = select_payload_encoding(canonical_payload);
        let signable = envelope_signable_bytes(
            WIRE_V4_VERSION,
            &agent_id,
            &topic_id,
            created_at_secs,
            encoding,
            canonical_payload,
            &wire_payload,
        );
        let sig = sign_with_ml_dsa(keypair.secret_key(), &signable)
            .map_err(|_| WireV4Error::SigningFailed)?;
        Ok(Self {
            version: WIRE_V4_VERSION,
            agent_id,
            topic_id,
            created_at_secs,
            encoding,
            payload: wire_payload,
            signature: sig.as_bytes().to_vec(),
        })
    }

    /// Encode with the typed [`WIRE_V4_ENVELOPE_PREFIX`] (`X0XV4E`) prefix.
    pub fn encode(&self) -> Result<Vec<u8>, WireV4Error> {
        let body = postcard::to_stdvec(self).map_err(|_| WireV4Error::InvalidBody)?;
        let total = WIRE_V4_ENVELOPE_PREFIX.len().saturating_add(body.len());
        if total > MAX_V4_ENVELOPE_WIRE_BYTES {
            return Err(WireV4Error::FrameTooLarge {
                size: total,
                limit: MAX_V4_ENVELOPE_WIRE_BYTES,
            });
        }
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(WIRE_V4_ENVELOPE_PREFIX);
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Decode a prefixed `X0XV4E` wire frame with strict ADR 0085 exact-body
    /// consumption (rejecting any trailing bytes).
    pub fn decode(wire: &[u8]) -> Result<Self, WireV4Error> {
        if wire.len() > MAX_V4_ENVELOPE_WIRE_BYTES {
            return Err(WireV4Error::FrameTooLarge {
                size: wire.len(),
                limit: MAX_V4_ENVELOPE_WIRE_BYTES,
            });
        }
        let body = wire
            .strip_prefix(WIRE_V4_ENVELOPE_PREFIX)
            .ok_or(WireV4Error::BadPrefix)?;
        let (envelope, rest) =
            postcard::take_from_bytes::<Self>(body).map_err(|_| WireV4Error::InvalidBody)?;
        if !rest.is_empty() {
            return Err(WireV4Error::TrailingBytes { count: rest.len() });
        }
        if envelope.version != WIRE_V4_VERSION {
            return Err(WireV4Error::UnsupportedVersion(envelope.version));
        }
        Ok(envelope)
    }

    /// Verify freshness, key-ref binding, ML-DSA-65 signature, bounded
    /// decompression, and apply-time revocation.
    pub fn verify<R, F>(
        &self,
        now_secs: u64,
        max_skew_secs: u64,
        resolve_key: R,
        is_revoked: F,
    ) -> Result<VerifiedV4Envelope, WireV4Error>
    where
        R: FnOnce(AgentId) -> Option<MlDsaPublicKey>,
        F: FnOnce(AgentId, &[u8; 32], u64) -> bool,
    {
        if self.version != WIRE_V4_VERSION {
            return Err(WireV4Error::UnsupportedVersion(self.version));
        }
        check_freshness(self.created_at_secs, now_secs, max_skew_secs)?;
        if self.signature.len() != ML_DSA_65_SIG_BYTES {
            return Err(WireV4Error::BadSignature);
        }

        let agent_id = AgentId(self.agent_id);
        let pubkey = resolve_key(agent_id).ok_or(WireV4Error::UnknownSigner)?;
        if AgentId::from_public_key(&pubkey) != agent_id {
            return Err(WireV4Error::UnknownSigner);
        }

        let canonical_payload =
            decode_payload_bounded(self.encoding, &self.payload, MAX_V4_PAYLOAD_BYTES)?;
        let signable = envelope_signable_bytes(
            self.version,
            &self.agent_id,
            &self.topic_id,
            self.created_at_secs,
            self.encoding,
            &canonical_payload,
            &self.payload,
        );
        let sig =
            MlDsaSignature::from_bytes(&self.signature).map_err(|_| WireV4Error::BadSignature)?;
        verify_with_ml_dsa(&pubkey, &signable, &sig).map_err(|_| WireV4Error::BadSignature)?;

        if is_revoked(agent_id, &self.topic_id, self.created_at_secs) {
            return Err(WireV4Error::SignerRevoked);
        }

        let msg_id = v4_content_msg_id(&self.topic_id, &canonical_payload);
        Ok(VerifiedV4Envelope {
            agent_id,
            topic_id: self.topic_id,
            created_at_secs: self.created_at_secs,
            msg_id,
            payload: canonical_payload,
        })
    }
}

/// Header of a self-contained terminal Merkle-batched V4 envelope (`X0XV4B`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct V4BatchHeader {
    /// Wire format version (must be [`WIRE_V4_VERSION`]).
    pub version: u8,
    /// Single author's 32-byte `AgentId` key reference.
    pub agent_id: [u8; 32],
    /// Batch creation Unix timestamp in seconds.
    pub batch_created_at_secs: u64,
    /// Exact item count (`1..=MAX_V4_BATCH_ITEMS`).
    pub count: u16,
    /// Single ML-DSA-65 signature (3,309 bytes) covering the Merkle root of all
    /// items plus `version`, `agent_id`, `batch_created_at_secs`, and `count`.
    pub root_sig: Vec<u8>,
}

/// Single item carried inside a [`V4BatchEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct V4BatchWireItem {
    /// 32-byte `TopicId`.
    pub topic_id: [u8; 32],
    /// Per-item origin Unix timestamp in seconds.
    pub item_created_at_secs: u64,
    /// Explicit encoding tag (`Raw` or `Deflate`).
    pub encoding: PayloadEncoding,
    /// Raw or selectively compressed payload bytes.
    pub payload: Vec<u8>,
}

/// Input item supplied to [`V4BatchEnvelope::seal`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V4BatchInputItem<'a> {
    /// 32-byte `TopicId`.
    pub topic_id: [u8; 32],
    /// Per-item origin Unix timestamp in seconds.
    pub item_created_at_secs: u64,
    /// Canonical uncompressed payload bytes.
    pub payload: &'a [u8],
}

/// Self-contained terminal Merkle-batched V4 envelope (`X0XV4B`).
///
/// Valid strictly on peer-verified targeted/catch-up streams: carries all
/// items inline (0 wire Merkle paths, 0 cache-miss risk) under one FIPS 204
/// ML-DSA-65 signature (`~207 B/item` crypto at `n = 16`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct V4BatchEnvelope {
    /// Batch header carrying author key-ref, timestamp, item count, and root signature.
    pub header: V4BatchHeader,
    /// Ordered batch items (exact length `header.count`).
    pub items: Vec<V4BatchWireItem>,
}

/// Single verified, non-revoked item yielded by [`VerifiedTerminalBatch`].
///
/// Intentionally does not implement `Serialize` so terminal batch items cannot
/// be forwarded or re-emitted as bare wire frames (`#2188` invariant 1).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct VerifiedBatchItem {
    /// Zero-based index inside the received batch.
    pub index: usize,
    /// 32-byte `TopicId`.
    pub topic_id: [u8; 32],
    /// Per-item origin Unix timestamp in seconds.
    pub item_created_at_secs: u64,
    /// Content-bound dedupe ID matching [`V4Envelope::verify`]'s `msg_id`.
    pub msg_id: [u8; 32],
    /// Canonical uncompressed payload bytes.
    pub payload: Vec<u8>,
}

/// Verified terminal-only batch output returned by
/// [`V4BatchEnvelope::verify_terminal`].
///
/// Intentionally has no `Serialize` impl and no wire re-encoding method:
/// callers apply verified items locally and never forward the batch or
/// re-emit bare items.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct VerifiedTerminalBatch {
    /// Verified author `AgentId`.
    pub agent_id: AgentId,
    /// Verified batch creation timestamp.
    pub batch_created_at_secs: u64,
    /// Verified, fresh, non-revoked items ready for local application.
    pub items: Vec<VerifiedBatchItem>,
    /// Indices of items withheld at apply time by the revocation predicate.
    pub revoked_indices: Vec<usize>,
}

impl V4BatchEnvelope {
    /// Seal `1..=MAX_V4_BATCH_ITEMS` items from one author into a self-contained
    /// terminal Merkle-batched [`V4BatchEnvelope`] under a single ML-DSA-65
    /// root signature.
    pub fn seal(
        keypair: &AgentKeypair,
        batch_created_at_secs: u64,
        inputs: &[V4BatchInputItem<'_>],
    ) -> Result<Self, WireV4Error> {
        if inputs.is_empty() || inputs.len() > MAX_V4_BATCH_ITEMS {
            return Err(WireV4Error::InvalidBatchCount {
                header_count: u16::try_from(inputs.len()).unwrap_or(u16::MAX),
                actual_len: inputs.len(),
            });
        }

        let mut total_decompressed = 0usize;
        let mut wire_items = Vec::with_capacity(inputs.len());
        let mut leaves = Vec::with_capacity(inputs.len());

        for item in inputs {
            if item.payload.len() > MAX_V4_PAYLOAD_BYTES {
                return Err(WireV4Error::PayloadTooLarge {
                    limit: MAX_V4_PAYLOAD_BYTES,
                });
            }
            total_decompressed = total_decompressed.saturating_add(item.payload.len());
            if total_decompressed > MAX_V4_BATCH_DECOMPRESSED_BYTES {
                return Err(WireV4Error::PayloadTooLarge {
                    limit: MAX_V4_BATCH_DECOMPRESSED_BYTES,
                });
            }
            let (encoding, wire_payload) = select_payload_encoding(item.payload);
            leaves.push(batch_leaf_hash(
                &item.topic_id,
                item.item_created_at_secs,
                encoding,
                item.payload,
                &wire_payload,
            ));
            wire_items.push(V4BatchWireItem {
                topic_id: item.topic_id,
                item_created_at_secs: item.item_created_at_secs,
                encoding,
                payload: wire_payload,
            });
        }

        let agent_id = keypair.agent_id().0;
        let count =
            u16::try_from(wire_items.len()).map_err(|_| WireV4Error::InvalidBatchCount {
                header_count: u16::MAX,
                actual_len: wire_items.len(),
            })?;
        let merkle_root = compute_merkle_root(&leaves);
        let signable = batch_root_signable_bytes(
            WIRE_V4_VERSION,
            &agent_id,
            batch_created_at_secs,
            count,
            &merkle_root,
        );
        let sig = sign_with_ml_dsa(keypair.secret_key(), &signable)
            .map_err(|_| WireV4Error::SigningFailed)?;

        Ok(Self {
            header: V4BatchHeader {
                version: WIRE_V4_VERSION,
                agent_id,
                batch_created_at_secs,
                count,
                root_sig: sig.as_bytes().to_vec(),
            },
            items: wire_items,
        })
    }

    /// Encode with the typed [`WIRE_V4_BATCH_PREFIX`] (`X0XV4B`) prefix.
    pub fn encode(&self) -> Result<Vec<u8>, WireV4Error> {
        let body = postcard::to_stdvec(self).map_err(|_| WireV4Error::InvalidBody)?;
        let total = WIRE_V4_BATCH_PREFIX.len().saturating_add(body.len());
        if total > MAX_V4_BATCH_WIRE_BYTES {
            return Err(WireV4Error::FrameTooLarge {
                size: total,
                limit: MAX_V4_BATCH_WIRE_BYTES,
            });
        }
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(WIRE_V4_BATCH_PREFIX);
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Decode a prefixed `X0XV4B` wire frame with strict ADR 0085 exact-body
    /// consumption and hard count validation.
    pub fn decode(wire: &[u8]) -> Result<Self, WireV4Error> {
        if wire.len() > MAX_V4_BATCH_WIRE_BYTES {
            return Err(WireV4Error::FrameTooLarge {
                size: wire.len(),
                limit: MAX_V4_BATCH_WIRE_BYTES,
            });
        }
        let body = wire
            .strip_prefix(WIRE_V4_BATCH_PREFIX)
            .ok_or(WireV4Error::BadPrefix)?;
        let (batch, rest) =
            postcard::take_from_bytes::<Self>(body).map_err(|_| WireV4Error::InvalidBody)?;
        if !rest.is_empty() {
            return Err(WireV4Error::TrailingBytes { count: rest.len() });
        }
        if batch.header.version != WIRE_V4_VERSION {
            return Err(WireV4Error::UnsupportedVersion(batch.header.version));
        }
        let declared = usize::from(batch.header.count);
        if declared == 0 || declared > MAX_V4_BATCH_ITEMS || batch.items.len() != declared {
            return Err(WireV4Error::InvalidBatchCount {
                header_count: batch.header.count,
                actual_len: batch.items.len(),
            });
        }
        Ok(batch)
    }

    /// Verify the batch header, per-item freshness, bounded decompression,
    /// Merkle root ML-DSA-65 signature, and per-item apply-time revocation,
    /// returning a non-forwardable [`VerifiedTerminalBatch`].
    pub fn verify_terminal<R, F>(
        &self,
        now_secs: u64,
        max_skew_secs: u64,
        resolve_key: R,
        mut is_item_revoked: F,
    ) -> Result<VerifiedTerminalBatch, WireV4Error>
    where
        R: FnOnce(AgentId) -> Option<MlDsaPublicKey>,
        F: FnMut(AgentId, &[u8; 32], u64) -> bool,
    {
        if self.header.version != WIRE_V4_VERSION {
            return Err(WireV4Error::UnsupportedVersion(self.header.version));
        }
        let declared = usize::from(self.header.count);
        if declared == 0 || declared > MAX_V4_BATCH_ITEMS || self.items.len() != declared {
            return Err(WireV4Error::InvalidBatchCount {
                header_count: self.header.count,
                actual_len: self.items.len(),
            });
        }
        check_freshness(self.header.batch_created_at_secs, now_secs, max_skew_secs)?;
        if self.header.root_sig.len() != ML_DSA_65_SIG_BYTES {
            return Err(WireV4Error::BadSignature);
        }

        let agent_id = AgentId(self.header.agent_id);
        let pubkey = resolve_key(agent_id).ok_or(WireV4Error::UnknownSigner)?;
        if AgentId::from_public_key(&pubkey) != agent_id {
            return Err(WireV4Error::UnknownSigner);
        }

        let mut total_decompressed = 0usize;
        let mut decoded_payloads = Vec::with_capacity(self.items.len());
        let mut leaves = Vec::with_capacity(self.items.len());

        for item in &self.items {
            check_freshness(item.item_created_at_secs, now_secs, max_skew_secs)?;
            let remaining = MAX_V4_BATCH_DECOMPRESSED_BYTES.saturating_sub(total_decompressed);
            let item_limit = MAX_V4_PAYLOAD_BYTES.min(remaining);
            let canonical = decode_payload_bounded(item.encoding, &item.payload, item_limit)?;
            total_decompressed = total_decompressed.saturating_add(canonical.len());
            leaves.push(batch_leaf_hash(
                &item.topic_id,
                item.item_created_at_secs,
                item.encoding,
                &canonical,
                &item.payload,
            ));
            decoded_payloads.push(canonical);
        }

        let merkle_root = compute_merkle_root(&leaves);
        let signable = batch_root_signable_bytes(
            self.header.version,
            &self.header.agent_id,
            self.header.batch_created_at_secs,
            self.header.count,
            &merkle_root,
        );
        let sig = MlDsaSignature::from_bytes(&self.header.root_sig)
            .map_err(|_| WireV4Error::BadSignature)?;
        verify_with_ml_dsa(&pubkey, &signable, &sig).map_err(|_| WireV4Error::BadSignature)?;

        let mut verified_items = Vec::with_capacity(self.items.len());
        let mut revoked_indices = Vec::new();
        for (index, (wire_item, payload)) in self.items.iter().zip(decoded_payloads).enumerate() {
            if is_item_revoked(
                agent_id,
                &wire_item.topic_id,
                wire_item.item_created_at_secs,
            ) {
                revoked_indices.push(index);
                continue;
            }
            let msg_id = v4_content_msg_id(&wire_item.topic_id, &payload);
            verified_items.push(VerifiedBatchItem {
                index,
                topic_id: wire_item.topic_id,
                item_created_at_secs: wire_item.item_created_at_secs,
                msg_id,
                payload,
            });
        }

        Ok(VerifiedTerminalBatch {
            agent_id,
            batch_created_at_secs: self.header.batch_created_at_secs,
            items: verified_items,
            revoked_indices,
        })
    }
}

/// Bounded FIFO+TTL duplicate/replay cache keyed by `(sender, v4_content_msg_id)`.
///
/// Scoped per authenticated sender so a peer cannot pre-poison another
/// author's content id, while preserving `X0XV4E` ↔ `X0XV4B` cross-dedupe
/// for the same author.
#[derive(Debug)]
pub struct WireV4DedupeCache {
    capacity: usize,
    ttl_secs: u64,
    seen: HashMap<(AgentId, [u8; 32]), u64>,
    order: VecDeque<((AgentId, [u8; 32]), u64)>,
}

impl Default for WireV4DedupeCache {
    fn default() -> Self {
        Self::new(DEFAULT_V4_DEDUPE_CAPACITY, DEFAULT_V4_DEDUPE_TTL_SECS)
    }
}

impl WireV4DedupeCache {
    /// Construct a bounded dedupe cache with explicit capacity and TTL.
    #[must_use]
    pub fn new(capacity: usize, ttl_secs: u64) -> Self {
        Self {
            capacity: capacity.max(1),
            ttl_secs,
            seen: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn evict_expired(&mut self, now_secs: u64) {
        while let Some(&(key, inserted_at)) = self.order.front() {
            if now_secs.saturating_sub(inserted_at) <= self.ttl_secs {
                break;
            }
            self.order.pop_front();
            if self.seen.get(&key).copied() == Some(inserted_at) {
                self.seen.remove(&key);
            }
        }
    }

    /// Whether `(sender, msg_id)` is already live within TTL without mutating
    /// membership (except evicting expired entries).
    pub fn contains(&mut self, sender: AgentId, msg_id: [u8; 32], now_secs: u64) -> bool {
        self.evict_expired(now_secs);
        let key = (sender, msg_id);
        match self.seen.get(&key).copied() {
            Some(inserted_at) if now_secs.saturating_sub(inserted_at) <= self.ttl_secs => true,
            Some(_) => {
                self.seen.remove(&key);
                false
            }
            None => false,
        }
    }

    /// Record `(sender, msg_id)` if not already live within TTL.
    ///
    /// Returns `true` when newly inserted (deliver), or `false` when already
    /// seen within `ttl_secs` (duplicate — suppress).
    pub fn check_and_insert(&mut self, sender: AgentId, msg_id: [u8; 32], now_secs: u64) -> bool {
        if self.contains(sender, msg_id, now_secs) {
            return false;
        }
        let key = (sender, msg_id);
        while self.seen.len() >= self.capacity {
            let Some((oldest_key, oldest_ts)) = self.order.pop_front() else {
                break;
            };
            if self.seen.get(&oldest_key).copied() == Some(oldest_ts) {
                self.seen.remove(&oldest_key);
            }
        }
        self.seen.insert(key, now_secs);
        self.order.push_back((key, now_secs));
        true
    }

    /// Current number of live entries in the dedupe cache.
    #[must_use]
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// Whether the dedupe cache has no live entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

/// Verified, non-duplicate, non-revoked item yielded by [`WireV4Receiver`].
///
/// Intentionally does not implement `Serialize`: items delivered from a
/// terminal batch (`from_batch == true`) must only be applied locally and
/// never re-emitted onto gossip.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct VerifiedV4Delivery {
    /// Authenticated sender `AgentId`.
    pub sender: AgentId,
    /// Target 32-byte topic identifier.
    pub topic_id: [u8; 32],
    /// Origin timestamp in Unix seconds.
    pub created_at_secs: u64,
    /// Content-bound cross-dedupe id (`v4_content_msg_id(topic_id, payload)`).
    pub msg_id: [u8; 32],
    /// Verified canonical (decompressed) payload bytes.
    pub payload: Vec<u8>,
    /// Whether this delivery originated from a `V4BatchEnvelope` (`X0XV4B`).
    pub from_batch: bool,
}

/// Outcome of processing one inbound `X0XV4E` or `X0XV4B` DM frame.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct WireV4IngestOutcome {
    /// Verified, non-revoked, non-duplicate items delivered locally.
    pub deliveries: Vec<VerifiedV4Delivery>,
    /// Number of verified items suppressed by the shared cross-dedupe cache.
    pub deduplicated: usize,
    /// Number of verified items dropped by apply-time revocation/block policy.
    pub revoked: usize,
    /// Number of verified items not yet delivered (no local subscriber,
    /// withheld pending revocation resync, or on a group store topic whose
    /// roster has not arrived), left out of dedupe for retry.
    pub undelivered: usize,
    /// Whether the inbound frame was a `V4BatchEnvelope` (`X0XV4B`).
    pub from_batch: bool,
}

/// Inbound processor for `X0XV4E` and `X0XV4B` typed DM frames.
///
/// Enforces authenticated DM transport, sender identity binding, pure-PQC
/// ML-DSA-65 verification, ADR 0085 exact-body decode, bounded decompression,
/// freshness, apply-time revocation, and sender-scoped cross-framing
/// deduplication.
#[derive(Debug)]
pub struct WireV4Receiver {
    dedupe: Mutex<WireV4DedupeCache>,
    max_clock_skew_secs: u64,
}

impl Default for WireV4Receiver {
    fn default() -> Self {
        Self::new(
            DEFAULT_V4_DEDUPE_CAPACITY,
            DEFAULT_V4_DEDUPE_TTL_SECS,
            DEFAULT_V4_MAX_CLOCK_SKEW_SECS,
        )
    }
}

impl WireV4Receiver {
    /// Create a receiver with explicit dedupe capacity, TTL, and freshness skew.
    #[must_use]
    pub fn new(dedupe_capacity: usize, dedupe_ttl_secs: u64, max_clock_skew_secs: u64) -> Self {
        Self {
            dedupe: Mutex::new(WireV4DedupeCache::new(dedupe_capacity, dedupe_ttl_secs)),
            max_clock_skew_secs,
        }
    }

    /// Decode, authenticate, check revocation, and filter against the dedupe
    /// cache WITHOUT inserting into dedupe yet. Call [`Self::commit_delivered`]
    /// for each item only after local terminal delivery succeeds.
    pub fn decode_and_verify_dm_payload<R, F>(
        &self,
        authenticated_dm_sender: AgentId,
        dm_verified: bool,
        raw: &[u8],
        now_secs: u64,
        resolve_pubkey: R,
        mut is_revoked: F,
    ) -> Result<WireV4IngestOutcome, WireV4Error>
    where
        R: FnOnce(AgentId) -> Option<MlDsaPublicKey>,
        F: FnMut(AgentId, &[u8; 32], u64) -> bool,
    {
        if !dm_verified {
            return Err(WireV4Error::UnverifiedTransport);
        }

        if raw.starts_with(WIRE_V4_ENVELOPE_PREFIX) {
            let envelope = V4Envelope::decode(raw)?;
            if envelope.agent_id != *authenticated_dm_sender.as_bytes() {
                return Err(WireV4Error::SenderMismatch);
            }
            let verified = envelope.verify(
                now_secs,
                self.max_clock_skew_secs,
                resolve_pubkey,
                |agent, topic_id, ts| is_revoked(agent, topic_id, ts),
            )?;
            let mut cache = self
                .dedupe
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if cache.contains(verified.agent_id, verified.msg_id, now_secs) {
                return Ok(WireV4IngestOutcome {
                    deliveries: Vec::new(),
                    deduplicated: 1,
                    revoked: 0,
                    undelivered: 0,
                    from_batch: false,
                });
            }
            return Ok(WireV4IngestOutcome {
                deliveries: vec![VerifiedV4Delivery {
                    sender: verified.agent_id,
                    topic_id: verified.topic_id,
                    created_at_secs: verified.created_at_secs,
                    msg_id: verified.msg_id,
                    payload: verified.payload,
                    from_batch: false,
                }],
                deduplicated: 0,
                revoked: 0,
                undelivered: 0,
                from_batch: false,
            });
        }

        if raw.starts_with(WIRE_V4_BATCH_PREFIX) {
            let batch = V4BatchEnvelope::decode(raw)?;
            if batch.header.agent_id != *authenticated_dm_sender.as_bytes() {
                return Err(WireV4Error::SenderMismatch);
            }
            let verified = batch.verify_terminal(
                now_secs,
                self.max_clock_skew_secs,
                resolve_pubkey,
                |agent, topic_id, ts| is_revoked(agent, topic_id, ts),
            )?;
            let revoked = verified.revoked_indices.len();
            let mut deliveries = Vec::with_capacity(verified.items.len());
            let mut deduplicated = 0usize;
            let mut batch_seen = HashSet::with_capacity(verified.items.len());
            let mut cache = self
                .dedupe
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for item in verified.items {
                if cache.contains(verified.agent_id, item.msg_id, now_secs)
                    || !batch_seen.insert(item.msg_id)
                {
                    deduplicated += 1;
                } else {
                    deliveries.push(VerifiedV4Delivery {
                        sender: verified.agent_id,
                        topic_id: item.topic_id,
                        created_at_secs: item.item_created_at_secs,
                        msg_id: item.msg_id,
                        payload: item.payload,
                        from_batch: true,
                    });
                }
            }
            return Ok(WireV4IngestOutcome {
                deliveries,
                deduplicated,
                revoked,
                undelivered: 0,
                from_batch: true,
            });
        }

        Err(WireV4Error::BadPrefix)
    }

    /// Record `(sender, msg_id)` in the cross-dedupe cache after local
    /// terminal delivery has succeeded.
    pub fn commit_delivered(&self, sender: AgentId, msg_id: [u8; 32], now_secs: u64) {
        let mut cache = self
            .dedupe
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _ = cache.check_and_insert(sender, msg_id, now_secs);
    }

    /// Decode, authenticate, check revocation, and immediately commit verified
    /// items into the cross-dedupe cache.
    pub fn process_dm_payload<R, F>(
        &self,
        authenticated_dm_sender: AgentId,
        dm_verified: bool,
        raw: &[u8],
        now_secs: u64,
        resolve_pubkey: R,
        is_revoked: F,
    ) -> Result<WireV4IngestOutcome, WireV4Error>
    where
        R: FnOnce(AgentId) -> Option<MlDsaPublicKey>,
        F: FnMut(AgentId, &[u8; 32], u64) -> bool,
    {
        let outcome = self.decode_and_verify_dm_payload(
            authenticated_dm_sender,
            dm_verified,
            raw,
            now_secs,
            resolve_pubkey,
            is_revoked,
        )?;
        for delivery in &outcome.deliveries {
            self.commit_delivered(delivery.sender, delivery.msg_id, now_secs);
        }
        Ok(outcome)
    }
}

impl crate::Agent {
    /// Whether `recipient` has a current verified capability advert carrying
    /// bit 25 (`WIRE_V4_ENVELOPE`), permitting `X0XV4E` and `X0XV4B` frames.
    #[must_use]
    pub fn peer_supports_wire_v4(&self, recipient: &AgentId) -> bool {
        self.capability_store.peer_has_verified_capability(
            recipient,
            crate::dm::CapabilityRegistry::WIRE_V4_ENVELOPE,
        )
    }

    /// Seal and send a single-origin Pure-PQC V4 envelope (`X0XV4E`) over the
    /// capability-gated DM carrier.
    ///
    /// Fails closed on self-send and when the recipient lacks a current
    /// verified advert carrying bit 25 (`wire_v4_envelope`).
    pub async fn send_v4_envelope(
        &self,
        recipient: &AgentId,
        topic_id: [u8; 32],
        payload: &[u8],
    ) -> Result<crate::dm::DmReceipt, crate::dm::DmError> {
        if *recipient == self.identity.agent_id() {
            return Err(crate::dm::DmError::EnvelopeConstruction(
                "cannot send V4 envelope to self over DM carrier".to_string(),
            ));
        }
        let now_secs = Self::unix_timestamp_secs();
        let envelope = V4Envelope::seal(self.identity.agent_keypair(), topic_id, now_secs, payload)
            .map_err(|e| crate::dm::DmError::EnvelopeConstruction(e.to_string()))?;
        let wire = envelope
            .encode()
            .map_err(|e| crate::dm::DmError::EnvelopeConstruction(e.to_string()))?;
        if wire.len() > crate::dm::BASELINE_MAX_PAYLOAD_BYTES {
            return Err(crate::dm::DmError::PayloadTooLarge {
                len: wire.len(),
                max: crate::dm::BASELINE_MAX_PAYLOAD_BYTES,
                limit: crate::dm::DmPayloadLimit::TypedCarrier,
            });
        }
        let config = crate::dm::DmSendConfig {
            require_durable_app_ack: true,
            ..crate::dm::DmSendConfig::default()
        };
        self.send_direct_with_config(recipient, wire, config).await
    }

    /// Seal and send a self-contained terminal Merkle batch (`X0XV4B`) over the
    /// capability-gated DM carrier.
    ///
    /// Fails closed on self-send and when the recipient lacks a current
    /// verified advert carrying bit 25 (`wire_v4_envelope`).
    pub async fn send_v4_batch(
        &self,
        recipient: &AgentId,
        items: &[V4BatchInputItem<'_>],
    ) -> Result<crate::dm::DmReceipt, crate::dm::DmError> {
        if *recipient == self.identity.agent_id() {
            return Err(crate::dm::DmError::EnvelopeConstruction(
                "cannot send V4 batch to self over DM carrier".to_string(),
            ));
        }
        let now_secs = Self::unix_timestamp_secs();
        let batch = V4BatchEnvelope::seal(self.identity.agent_keypair(), now_secs, items)
            .map_err(|e| crate::dm::DmError::EnvelopeConstruction(e.to_string()))?;
        let wire = batch
            .encode()
            .map_err(|e| crate::dm::DmError::EnvelopeConstruction(e.to_string()))?;
        if wire.len() > crate::dm::BASELINE_MAX_PAYLOAD_BYTES {
            return Err(crate::dm::DmError::PayloadTooLarge {
                len: wire.len(),
                max: crate::dm::BASELINE_MAX_PAYLOAD_BYTES,
                limit: crate::dm::DmPayloadLimit::TypedCarrier,
            });
        }
        let config = crate::dm::DmSendConfig {
            require_durable_app_ack: true,
            ..crate::dm::DmSendConfig::default()
        };
        self.send_direct_with_config(recipient, wire, config).await
    }

    /// Verify, cross-dedupe, and terminally apply one inbound `X0XV4E` or
    /// `X0XV4B` typed DM payload to local subscribers (never re-emitting onto
    /// the gossip mesh), committing dedupe entries and releasing a durable v2
    /// ACK strictly after local subscriber delivery succeeds.
    pub async fn handle_wire_v4_typed_delivery(
        &self,
        receiver: &WireV4Receiver,
        mut typed: crate::dm_inbox::DmTypedPayload,
    ) -> Result<WireV4IngestOutcome, WireV4Error> {
        let sender = typed.sender;
        let sender_pubkey_bytes = {
            let cache = self.identity_discovery_cache.read().await;
            cache
                .get(&sender)
                .map(|entry| entry.agent_public_key.clone())
                .filter(|key| !key.is_empty())
        };
        let sender_pubkey_bytes = match sender_pubkey_bytes {
            Some(bytes) => Some(bytes),
            None => self
                .peer_evidence()
                .usable(
                    sender,
                    typed.machine_id,
                    crate::dm_capability::now_unix_ms(),
                )
                .map(|view| view.announcement.agent_public_key.clone())
                .filter(|key| !key.is_empty()),
        };
        let sender_pubkey = sender_pubkey_bytes
            .as_deref()
            .and_then(|bytes| MlDsaPublicKey::from_bytes(bytes).ok());
        let sender_revoked = match self.gossip_runtime.as_ref() {
            Some(runtime) => runtime.pubsub().is_sender_revoked_or_blocked(&sender).await,
            None => self.revocation_set.read().await.is_agent_revoked(&sender),
        };
        let now_secs = Self::unix_timestamp_secs();
        let candidate = match receiver.decode_and_verify_dm_payload(
            sender,
            typed.verified,
            &typed.payload,
            now_secs,
            |expected| {
                (expected == sender)
                    .then(|| sender_pubkey.clone())
                    .flatten()
            },
            |_, _, _| sender_revoked,
        ) {
            Ok(outcome) => outcome,
            Err(err) => {
                if let Some(completion) = typed.completion.take() {
                    let _ = completion.send(Err(err.to_string()));
                }
                return Err(err);
            }
        };

        let Some(runtime) = self.gossip_runtime.as_ref() else {
            let err = WireV4Error::GossipRuntimeUnavailable;
            if let Some(completion) = typed.completion.take() {
                let _ = completion.send(Err(err.to_string()));
            }
            return Err(err);
        };
        let Some(pk_bytes) = sender_pubkey_bytes else {
            let err = WireV4Error::UnknownSigner;
            if let Some(completion) = typed.completion.take() {
                let _ = completion.send(Err(err.to_string()));
            }
            return Err(err);
        };

        let pubsub = runtime.pubsub();
        let mut delivered_items = Vec::with_capacity(candidate.deliveries.len());
        let mut revoked = candidate.revoked;
        let mut undelivered = 0usize;
        for delivery in candidate.deliveries {
            match pubsub.leaf_push_admission(&delivery.topic_id, &sender) {
                PushAdmission::Admitted => {}
                PushAdmission::Refused => {
                    revoked += 1;
                    continue;
                }
                PushAdmission::Pending => {
                    undelivered += 1;
                    continue;
                }
            }
            let topic_id = saorsa_gossip_types::TopicId::new(delivery.topic_id);
            match pubsub
                .deliver_terminal_local(
                    topic_id,
                    delivery.sender,
                    pk_bytes.clone(),
                    bytes::Bytes::from(delivery.payload.clone()),
                    delivery.msg_id,
                )
                .await
            {
                crate::gossip::pubsub::TerminalLocalDelivery::Delivered(n) if n > 0 => {
                    receiver.commit_delivered(delivery.sender, delivery.msg_id, now_secs);
                    delivered_items.push(delivery);
                }
                crate::gossip::pubsub::TerminalLocalDelivery::Refused => {
                    revoked += 1;
                }
                crate::gossip::pubsub::TerminalLocalDelivery::NoSubscribers
                | crate::gossip::pubsub::TerminalLocalDelivery::WithheldResync
                | crate::gossip::pubsub::TerminalLocalDelivery::Delivered(_) => {
                    undelivered += 1;
                }
            }
        }

        let outcome = WireV4IngestOutcome {
            deliveries: delivered_items,
            deduplicated: candidate.deduplicated,
            revoked,
            undelivered,
            from_batch: candidate.from_batch,
        };
        if let Some(completion) = typed.completion.take() {
            let completion_result = if outcome.undelivered > 0 {
                Err(format!(
                    "{} V4 item(s) not locally delivered; retry later",
                    outcome.undelivered
                ))
            } else if !outcome.deliveries.is_empty() {
                Ok(crate::dm_inbox::DmTypedPayloadCompletion::Inserted)
            } else if outcome.deduplicated > 0 {
                Ok(crate::dm_inbox::DmTypedPayloadCompletion::Duplicate)
            } else {
                Err("all batch items rejected by apply-time policy".to_string())
            };
            let _ = completion.send(completion_result);
        }
        Ok(outcome)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dm::CapabilityRegistry;

    fn test_topic(tag: u8) -> [u8; 32] {
        [tag; 32]
    }

    #[test]
    fn single_envelope_round_trip_selective_compression_and_capability_bit_25() {
        let kp = AgentKeypair::generate().expect("keypair");
        let now = 1_764_410_000u64;
        let topic = test_topic(0x11);

        let short_env = V4Envelope::seal(&kp, topic, now, b"hello v4").expect("seal");
        assert_eq!(short_env.encoding, PayloadEncoding::Raw);

        let compressible = format!("{{\"group\":\"alpha\",\"pad\":\"{}\"}}", "a".repeat(2048));
        let comp_env =
            V4Envelope::seal(&kp, topic, now, compressible.as_bytes()).expect("seal comp");
        assert_eq!(comp_env.encoding, PayloadEncoding::Deflate);
        assert!(comp_env.payload.len() < compressible.len() / 4);

        let wire = comp_env.encode().expect("encode");
        assert!(wire.starts_with(WIRE_V4_ENVELOPE_PREFIX));
        assert_eq!(
            CapabilityRegistry::required_for_payload(&wire),
            Some((CapabilityRegistry::WIRE_V4_ENVELOPE, "wire_v4_envelope"))
        );
        assert_eq!(CapabilityRegistry::WIRE_V4_ENVELOPE, 1 << 25);
        assert!(!CapabilityRegistry::current().supports(CapabilityRegistry::WIRE_V4_ENVELOPE));
        assert!(!CapabilityRegistry::advertised([WIRE_V4_ENVELOPE_PREFIX])
            .supports(CapabilityRegistry::WIRE_V4_ENVELOPE));
        assert!(!CapabilityRegistry::advertised([WIRE_V4_BATCH_PREFIX])
            .supports(CapabilityRegistry::WIRE_V4_ENVELOPE));
        assert!(
            CapabilityRegistry::advertised([WIRE_V4_ENVELOPE_PREFIX, WIRE_V4_BATCH_PREFIX,])
                .supports(CapabilityRegistry::WIRE_V4_ENVELOPE)
        );

        let mut with_trailing = wire.clone();
        with_trailing.push(0x00);
        assert_eq!(
            V4Envelope::decode(&with_trailing),
            Err(WireV4Error::TrailingBytes { count: 1 })
        );

        let decoded = V4Envelope::decode(&wire).expect("decode");
        let verified = decoded
            .verify(
                now + 10,
                DEFAULT_V4_MAX_CLOCK_SKEW_SECS,
                |id| (id == kp.agent_id()).then(|| kp.public_key().clone()),
                |_, _, _| false,
            )
            .expect("verify");
        assert_eq!(verified.agent_id, kp.agent_id());
        assert_eq!(verified.payload, compressible.as_bytes());
        assert_eq!(
            verified.msg_id,
            v4_content_msg_id(&topic, compressible.as_bytes())
        );

        let mut tampered_encoding = decoded.clone();
        tampered_encoding.encoding = PayloadEncoding::Raw;
        assert_eq!(
            tampered_encoding.verify(
                now + 10,
                DEFAULT_V4_MAX_CLOCK_SKEW_SECS,
                |id| (id == kp.agent_id()).then(|| kp.public_key().clone()),
                |_, _, _| false,
            ),
            Err(WireV4Error::BadSignature)
        );

        let mut tampered_payload = short_env.clone();
        tampered_payload.payload[0] ^= 0xFF;
        assert_eq!(
            tampered_payload.verify(
                now + 10,
                DEFAULT_V4_MAX_CLOCK_SKEW_SECS,
                |id| (id == kp.agent_id()).then(|| kp.public_key().clone()),
                |_, _, _| false,
            ),
            Err(WireV4Error::BadSignature)
        );

        assert_eq!(
            decoded.verify(
                now + 10,
                DEFAULT_V4_MAX_CLOCK_SKEW_SECS,
                |id| (id == kp.agent_id()).then(|| kp.public_key().clone()),
                |_, _, _| true,
            ),
            Err(WireV4Error::SignerRevoked)
        );
    }

    #[test]
    fn terminal_batch_n16_cross_dedupes_with_single_envelope_and_enforces_invariants() {
        let kp = AgentKeypair::generate().expect("keypair");
        let now = 1_764_410_000u64;

        let payloads: Vec<Vec<u8>> = (0..16u8)
            .map(|i| format!("catchup-item-{i:02}-{}", "x".repeat(400)).into_bytes())
            .collect();
        let inputs: Vec<V4BatchInputItem<'_>> = payloads
            .iter()
            .enumerate()
            .map(|(i, p)| V4BatchInputItem {
                topic_id: test_topic(i as u8 + 1),
                item_created_at_secs: now - u64::try_from(i).unwrap_or(0),
                payload: p,
            })
            .collect();

        let batch = V4BatchEnvelope::seal(&kp, now, &inputs).expect("seal batch");
        let wire = batch.encode().expect("encode batch");
        assert!(wire.starts_with(WIRE_V4_BATCH_PREFIX));
        assert_eq!(
            CapabilityRegistry::required_for_payload(&wire),
            Some((CapabilityRegistry::WIRE_V4_ENVELOPE, "wire_v4_envelope"))
        );
        assert_eq!(V4Envelope::decode(&wire), Err(WireV4Error::BadPrefix));

        assert_eq!(batch.header.root_sig.len(), ML_DSA_65_SIG_BYTES);
        assert!(
            wire.len() < 5_000,
            "16-item compressed batch should stay well under 5 KiB (got {} B)",
            wire.len()
        );

        let mut with_trailing = wire.clone();
        with_trailing.push(0xAA);
        assert_eq!(
            V4BatchEnvelope::decode(&with_trailing),
            Err(WireV4Error::TrailingBytes { count: 1 })
        );

        let mut tampered = V4BatchEnvelope::decode(&wire).expect("decode");
        tampered.items[7].item_created_at_secs += 1;
        assert_eq!(
            tampered.verify_terminal(
                now,
                DEFAULT_V4_MAX_CLOCK_SKEW_SECS,
                |id| (id == kp.agent_id()).then(|| kp.public_key().clone()),
                |_, _, _| false,
            ),
            Err(WireV4Error::BadSignature)
        );

        let mut reordered = V4BatchEnvelope::decode(&wire).expect("decode");
        reordered.items.swap(0, 1);
        assert_eq!(
            reordered.verify_terminal(
                now,
                DEFAULT_V4_MAX_CLOCK_SKEW_SECS,
                |id| (id == kp.agent_id()).then(|| kp.public_key().clone()),
                |_, _, _| false,
            ),
            Err(WireV4Error::BadSignature)
        );

        let decoded = V4BatchEnvelope::decode(&wire).expect("decode");
        let revoked_topic = test_topic(4);
        let verified = decoded
            .verify_terminal(
                now + 5,
                DEFAULT_V4_MAX_CLOCK_SKEW_SECS,
                |id| (id == kp.agent_id()).then(|| kp.public_key().clone()),
                |_agent, topic, _ts| *topic == revoked_topic,
            )
            .expect("verify terminal batch");
        assert_eq!(verified.revoked_indices, vec![3]);
        assert_eq!(verified.items.len(), 15);

        let single_twin = V4Envelope::seal(&kp, test_topic(1), now, &payloads[0])
            .expect("seal single twin")
            .verify(
                now + 5,
                DEFAULT_V4_MAX_CLOCK_SKEW_SECS,
                |id| (id == kp.agent_id()).then(|| kp.public_key().clone()),
                |_, _, _| false,
            )
            .expect("verify single twin");
        assert_eq!(verified.items[0].msg_id, single_twin.msg_id);
    }

    #[test]
    fn receive_side_enforces_count_bounds_aggregate_cap_freshness_key_binding_and_deflate_guards() {
        let kp = AgentKeypair::generate().expect("keypair");
        let other = AgentKeypair::generate().expect("other keypair");
        let now = 1_764_410_000u64;

        assert!(matches!(
            V4BatchEnvelope::seal(&kp, now, &[]),
            Err(WireV4Error::InvalidBatchCount { .. })
        ));
        let too_many: Vec<V4BatchInputItem<'_>> = (0..=MAX_V4_BATCH_ITEMS)
            .map(|_| V4BatchInputItem {
                topic_id: test_topic(1),
                item_created_at_secs: now,
                payload: b"x",
            })
            .collect();
        assert!(matches!(
            V4BatchEnvelope::seal(&kp, now, &too_many),
            Err(WireV4Error::InvalidBatchCount { .. })
        ));

        let valid_batch = V4BatchEnvelope::seal(
            &kp,
            now,
            &[V4BatchInputItem {
                topic_id: test_topic(1),
                item_created_at_secs: now,
                payload: b"ok",
            }],
        )
        .expect("seal");

        let zero_count = V4BatchEnvelope {
            header: V4BatchHeader {
                count: 0,
                ..valid_batch.header.clone()
            },
            items: Vec::new(),
        };
        let zero_wire = zero_count.encode().expect("encode");
        assert_eq!(
            V4BatchEnvelope::decode(&zero_wire),
            Err(WireV4Error::InvalidBatchCount {
                header_count: 0,
                actual_len: 0
            })
        );
        assert_eq!(
            zero_count.verify_terminal(
                now,
                DEFAULT_V4_MAX_CLOCK_SKEW_SECS,
                |id| (id == kp.agent_id()).then(|| kp.public_key().clone()),
                |_, _, _| false,
            ),
            Err(WireV4Error::InvalidBatchCount {
                header_count: 0,
                actual_len: 0
            })
        );

        let mismatched = V4BatchEnvelope {
            header: V4BatchHeader {
                count: 2,
                ..valid_batch.header.clone()
            },
            items: valid_batch.items.clone(),
        };
        let mismatched_wire = mismatched.encode().expect("encode");
        assert_eq!(
            V4BatchEnvelope::decode(&mismatched_wire),
            Err(WireV4Error::InvalidBatchCount {
                header_count: 2,
                actual_len: 1
            })
        );
        assert_eq!(
            mismatched.verify_terminal(
                now,
                DEFAULT_V4_MAX_CLOCK_SKEW_SECS,
                |id| (id == kp.agent_id()).then(|| kp.public_key().clone()),
                |_, _, _| false,
            ),
            Err(WireV4Error::InvalidBatchCount {
                header_count: 2,
                actual_len: 1
            })
        );

        let over_cap = V4BatchEnvelope {
            header: V4BatchHeader {
                count: u16::try_from(MAX_V4_BATCH_ITEMS + 1).expect("u16"),
                ..valid_batch.header.clone()
            },
            items: vec![valid_batch.items[0].clone(); MAX_V4_BATCH_ITEMS + 1],
        };
        let over_cap_wire = over_cap.encode().expect("encode");
        assert!(matches!(
            V4BatchEnvelope::decode(&over_cap_wire),
            Err(WireV4Error::InvalidBatchCount { .. })
        ));
        assert!(matches!(
            over_cap.verify_terminal(
                now,
                DEFAULT_V4_MAX_CLOCK_SKEW_SECS,
                |id| (id == kp.agent_id()).then(|| kp.public_key().clone()),
                |_, _, _| false,
            ),
            Err(WireV4Error::InvalidBatchCount { .. })
        ));

        let big_item_raw = vec![0x5Au8; 900 * 1024];
        let mut big_enc = DeflateEncoder::new(Vec::new(), Compression::best());
        big_enc.write_all(&big_item_raw).expect("write");
        let big_item_compressed = big_enc.finish().expect("finish");
        let agg_over_batch = V4BatchEnvelope {
            header: V4BatchHeader {
                count: 5,
                ..valid_batch.header.clone()
            },
            items: vec![
                V4BatchWireItem {
                    topic_id: test_topic(2),
                    item_created_at_secs: now,
                    encoding: PayloadEncoding::Deflate,
                    payload: big_item_compressed,
                };
                5
            ],
        };
        assert!(matches!(
            agg_over_batch.verify_terminal(
                now,
                DEFAULT_V4_MAX_CLOCK_SKEW_SECS,
                |id| (id == kp.agent_id()).then(|| kp.public_key().clone()),
                |_, _, _| false,
            ),
            Err(WireV4Error::PayloadTooLarge { .. })
        ));

        let stale_header = V4BatchEnvelope::seal(
            &kp,
            now - 1_000,
            &[V4BatchInputItem {
                topic_id: test_topic(1),
                item_created_at_secs: now,
                payload: b"fresh-item-stale-header",
            }],
        )
        .expect("seal");
        assert!(matches!(
            stale_header.verify_terminal(
                now,
                DEFAULT_V4_MAX_CLOCK_SKEW_SECS,
                |id| (id == kp.agent_id()).then(|| kp.public_key().clone()),
                |_, _, _| false,
            ),
            Err(WireV4Error::StaleTimestamp { .. })
        ));

        let stale_item = V4BatchEnvelope::seal(
            &kp,
            now,
            &[V4BatchInputItem {
                topic_id: test_topic(1),
                item_created_at_secs: now - 1_000,
                payload: b"stale",
            }],
        )
        .expect("seal");
        assert!(matches!(
            stale_item.verify_terminal(
                now,
                DEFAULT_V4_MAX_CLOCK_SKEW_SECS,
                |id| (id == kp.agent_id()).then(|| kp.public_key().clone()),
                |_, _, _| false,
            ),
            Err(WireV4Error::StaleTimestamp { .. })
        ));

        assert_eq!(
            valid_batch.verify_terminal(
                now,
                DEFAULT_V4_MAX_CLOCK_SKEW_SECS,
                |_| Some(other.public_key().clone()),
                |_, _, _| false,
            ),
            Err(WireV4Error::UnknownSigner)
        );

        let bomb_raw = vec![0u8; MAX_V4_PAYLOAD_BYTES + 1024];
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::best());
        enc.write_all(&bomb_raw).expect("write");
        let bomb_compressed = enc.finish().expect("finish");
        assert!(bomb_compressed.len() < 4096);
        assert_eq!(
            decode_payload_bounded(
                PayloadEncoding::Deflate,
                &bomb_compressed,
                MAX_V4_PAYLOAD_BYTES
            ),
            Err(WireV4Error::PayloadTooLarge {
                limit: MAX_V4_PAYLOAD_BYTES
            })
        );

        let mut trailing_enc = DeflateEncoder::new(Vec::new(), Compression::fast());
        trailing_enc
            .write_all(b"clean deflate payload")
            .expect("write");
        let mut with_deflate_trailing = trailing_enc.finish().expect("finish");
        with_deflate_trailing.extend_from_slice(&[0xDE, 0xAD]);
        assert_eq!(
            decode_payload_bounded(
                PayloadEncoding::Deflate,
                &with_deflate_trailing,
                MAX_V4_PAYLOAD_BYTES
            ),
            Err(WireV4Error::DecompressionFailed)
        );

        let mut trunc_enc = DeflateEncoder::new(Vec::new(), Compression::fast());
        trunc_enc
            .write_all(b"truncated deflate payload test data")
            .expect("write");
        let full_deflate = trunc_enc.finish().expect("finish");
        let truncated = &full_deflate[..full_deflate.len() / 2];
        assert_eq!(
            decode_payload_bounded(PayloadEncoding::Deflate, truncated, MAX_V4_PAYLOAD_BYTES),
            Err(WireV4Error::DecompressionFailed)
        );

        let single = V4Envelope::seal(&kp, test_topic(0x77), now, b"single check").expect("seal");
        assert!(matches!(
            single.verify(
                now + DEFAULT_V4_MAX_CLOCK_SKEW_SECS + 1,
                DEFAULT_V4_MAX_CLOCK_SKEW_SECS,
                |_| Some(kp.public_key().clone()),
                |_, _, _| false,
            ),
            Err(WireV4Error::StaleTimestamp { .. })
        ));
        assert_eq!(
            single.verify(
                now,
                DEFAULT_V4_MAX_CLOCK_SKEW_SECS,
                |_| Some(other.public_key().clone()),
                |_, _, _| false,
            ),
            Err(WireV4Error::UnknownSigner)
        );
    }

    #[test]
    fn wire_v4_receiver_enforces_transport_auth_sender_binding_revocation_and_cross_dedupe() {
        let alice = AgentKeypair::generate().expect("alice");
        let bob = AgentKeypair::generate().expect("bob");
        let now = 1_764_412_000u64;
        let topic = test_topic(0x33);
        let payload_a = b"shared-item-a";
        let payload_b = b"batch-only-item-b";

        let single_a = V4Envelope::seal(&alice, topic, now, payload_a).expect("seal a");
        let single_a_wire = single_a.encode().expect("encode a");

        let batch = V4BatchEnvelope::seal(
            &alice,
            now,
            &[
                V4BatchInputItem {
                    topic_id: topic,
                    item_created_at_secs: now,
                    payload: payload_a,
                },
                V4BatchInputItem {
                    topic_id: topic,
                    item_created_at_secs: now,
                    payload: payload_b,
                },
            ],
        )
        .expect("seal batch");
        let batch_wire = batch.encode().expect("encode batch");

        let receiver = WireV4Receiver::new(4, 60, DEFAULT_V4_MAX_CLOCK_SKEW_SECS);
        let resolve = |id: AgentId| {
            if id == alice.agent_id() {
                Some(alice.public_key().clone())
            } else if id == bob.agent_id() {
                Some(bob.public_key().clone())
            } else {
                None
            }
        };

        assert_eq!(
            receiver.process_dm_payload(
                alice.agent_id(),
                false,
                &single_a_wire,
                now,
                resolve,
                |_, _, _| false,
            ),
            Err(WireV4Error::UnverifiedTransport)
        );
        assert_eq!(
            receiver.process_dm_payload(
                bob.agent_id(),
                true,
                &single_a_wire,
                now,
                resolve,
                |_, _, _| false,
            ),
            Err(WireV4Error::SenderMismatch)
        );
        assert_eq!(
            receiver.process_dm_payload(
                bob.agent_id(),
                true,
                &batch_wire,
                now,
                resolve,
                |_, _, _| false,
            ),
            Err(WireV4Error::SenderMismatch)
        );
        assert_eq!(
            receiver.process_dm_payload(
                alice.agent_id(),
                true,
                b"NOTV4!payload",
                now,
                resolve,
                |_, _, _| false,
            ),
            Err(WireV4Error::BadPrefix)
        );
        assert_eq!(
            receiver.process_dm_payload(
                alice.agent_id(),
                true,
                &single_a_wire,
                now,
                resolve,
                |_, _, _| true,
            ),
            Err(WireV4Error::SignerRevoked)
        );

        let first = receiver
            .process_dm_payload(
                alice.agent_id(),
                true,
                &single_a_wire,
                now,
                resolve,
                |_, _, _| false,
            )
            .expect("single a");
        assert!(!first.from_batch);
        assert_eq!(first.deduplicated, 0);
        assert_eq!(first.deliveries.len(), 1);
        assert_eq!(first.deliveries[0].payload, payload_a);
        assert!(!first.deliveries[0].from_batch);

        let batch_out = receiver
            .process_dm_payload(
                alice.agent_id(),
                true,
                &batch_wire,
                now,
                resolve,
                |_, _, _| false,
            )
            .expect("batch");
        assert!(batch_out.from_batch);
        assert_eq!(batch_out.deduplicated, 1);
        assert_eq!(batch_out.deliveries.len(), 1);
        assert_eq!(batch_out.deliveries[0].payload, payload_b);
        assert!(batch_out.deliveries[0].from_batch);

        let single_b = V4Envelope::seal(&alice, topic, now, payload_b).expect("seal b");
        let single_b_wire = single_b.encode().expect("encode b");
        let dup_b = receiver
            .process_dm_payload(
                alice.agent_id(),
                true,
                &single_b_wire,
                now,
                resolve,
                |_, _, _| false,
            )
            .expect("dup b");
        assert_eq!(dup_b.deliveries.len(), 0);
        assert_eq!(dup_b.deduplicated, 1);

        let after_ttl = receiver
            .process_dm_payload(
                alice.agent_id(),
                true,
                &single_b_wire,
                now + 61,
                resolve,
                |_, _, _| false,
            )
            .expect("post ttl");
        assert_eq!(after_ttl.deliveries.len(), 1);
        assert_eq!(after_ttl.deduplicated, 0);
    }

    #[test]
    fn wire_v4_dedupe_cache_enforces_capacity_ttl_and_sender_isolation() {
        let alice = AgentId([0xA1; 32]);
        let bob = AgentId([0xB2; 32]);
        let mut cache = WireV4DedupeCache::new(2, 10);
        assert!(cache.is_empty());
        assert!(cache.check_and_insert(alice, [1u8; 32], 100));
        assert!(!cache.check_and_insert(alice, [1u8; 32], 105));
        assert!(cache.check_and_insert(bob, [1u8; 32], 105));
        assert_eq!(cache.len(), 2);
        assert!(cache.check_and_insert(alice, [3u8; 32], 106));
        assert_eq!(cache.len(), 2);
        assert!(cache.check_and_insert(alice, [1u8; 32], 107));
        assert!(cache.check_and_insert(alice, [3u8; 32], 120));
    }

    #[test]
    fn capability_store_fails_closed_for_wire_v4_and_prefixes_are_recognized() {
        use crate::dm::{DmCapabilities, DmError};
        use crate::dm_capability::{now_unix_ms, CapabilityStore};
        use crate::identity::MachineId;

        assert!(crate::dm_inbox::recognized_production_typed_prefix(
            WIRE_V4_ENVELOPE_PREFIX
        ));
        assert!(crate::dm_inbox::recognized_production_typed_prefix(
            WIRE_V4_BATCH_PREFIX
        ));

        let store = CapabilityStore::new();
        let peer = AgentId([0x44; 32]);
        let machine = MachineId([0x45; 32]);
        let now_ms = now_unix_ms();

        assert!(!store.peer_has_verified_capability(&peer, CapabilityRegistry::WIRE_V4_ENVELOPE));
        assert!(matches!(
            store.require_payload_capability(&peer, WIRE_V4_ENVELOPE_PREFIX),
            Err(DmError::RecipientCapabilityUnavailable {
                capability: "wire_v4_envelope"
            })
        ));
        assert!(matches!(
            store.require_payload_capability(&peer, WIRE_V4_BATCH_PREFIX),
            Err(DmError::RecipientCapabilityUnavailable {
                capability: "wire_v4_envelope"
            })
        ));

        let mut card_with_v4 = DmCapabilities::v2_durable_gossip_ready(vec![0x11; 1184]);
        card_with_v4.application_registry =
            CapabilityRegistry::advertised([WIRE_V4_ENVELOPE_PREFIX, WIRE_V4_BATCH_PREFIX]);
        assert!(store.insert_from_card(peer, machine, card_with_v4, now_ms));
        assert!(!store.peer_has_verified_capability(&peer, CapabilityRegistry::WIRE_V4_ENVELOPE));

        let without_v4 = DmCapabilities::v2_durable_gossip_ready(vec![0x11; 1184]);
        assert!(store.insert(peer, machine, without_v4, now_ms + 1));
        assert!(!store.peer_has_verified_capability(&peer, CapabilityRegistry::WIRE_V4_ENVELOPE));
        assert!(matches!(
            store.require_payload_capability(&peer, WIRE_V4_ENVELOPE_PREFIX),
            Err(DmError::RecipientUpgradeRequired {
                capability: "wire_v4_envelope"
            })
        ));

        let mut with_v4 = DmCapabilities::v2_durable_gossip_ready(vec![0x11; 1184]);
        with_v4.application_registry =
            CapabilityRegistry::advertised([WIRE_V4_ENVELOPE_PREFIX, WIRE_V4_BATCH_PREFIX]);
        assert!(store.insert(peer, machine, with_v4, now_ms + 2));
        assert!(store.peer_has_verified_capability(&peer, CapabilityRegistry::WIRE_V4_ENVELOPE));
        assert!(store
            .require_payload_capability(&peer, WIRE_V4_ENVELOPE_PREFIX)
            .is_ok());
        assert!(store
            .require_payload_capability(&peer, WIRE_V4_BATCH_PREFIX)
            .is_ok());
    }

    fn discovered(keypair: &AgentKeypair, now: u64) -> crate::DiscoveredAgent {
        crate::DiscoveredAgent {
            agent_id: keypair.agent_id(),
            machine_id: crate::identity::MachineId([0x10; 32]),
            user_id: None,
            addresses: Vec::new(),
            announced_at: now,
            last_seen: now,
            machine_public_key: Vec::new(),
            nat_type: None,
            can_receive_direct: None,
            is_relay: None,
            is_coordinator: None,
            reachable_via: Vec::new(),
            relay_candidates: Vec::new(),
            cert_not_after: None,
            agent_certificate: None,
            cert_digest: None,
            agent_public_key: keypair.public_key().as_bytes().to_vec(),
            self_name: None,
        }
    }

    #[tokio::test]
    async fn a_v4_item_on_a_group_topic_waits_for_the_roster_and_then_needs_a_member() {
        use crate::dm_inbox::{DmTypedPayload, DmTypedPayloadCompletion};
        use crate::gossip::{GossipConfig, GroupDelivery, GroupGossipRoster};
        use crate::identity::MachineId;

        let dir = tempfile::tempdir().expect("tmpdir");
        let agent = crate::Agent::builder()
            .with_identity_dir(dir.path())
            .with_machine_key(dir.path().join("machine.key"))
            .with_agent_key_path(dir.path().join("agent.key"))
            .with_user_key_path(dir.path().join("user.key"))
            .with_contact_store_path(dir.path().join("contacts.json"))
            .with_peer_cache_dir(dir.path().join("peers"))
            .with_gossip_config(GossipConfig {
                group_delivery: GroupDelivery::Roster,
                ..GossipConfig::default()
            })
            .with_network_config(crate::network::NetworkConfig {
                bind_addr: Some("127.0.0.1:0".parse().expect("loopback")),
                bootstrap_nodes: Vec::new(),
                port_mapping_enabled: false,
                mdns_enabled: false,
                ..crate::network::NetworkConfig::default()
            })
            .build()
            .await
            .expect("agent");
        let now = crate::Agent::unix_timestamp_secs();
        let (member, stranger) = (
            AgentKeypair::generate().expect("member"),
            AgentKeypair::generate().expect("stranger"),
        );
        for sender in [&member, &stranger] {
            agent
                .identity_discovery_cache
                .write()
                .await
                .insert(sender.agent_id(), discovered(sender, now));
        }
        let group = "ab".repeat(32);
        let store = format!("x0x/group/{group}/kv/01");
        let open = "some/open/topic".to_string();
        let id =
            |name: &str| *saorsa_gossip_types::TopicId::from_entity(name.as_bytes()).as_bytes();
        let pubsub = agent.pubsub().expect("gossip");
        let mut store_sub = pubsub.subscribe(store.clone()).await;
        let _open_sub = pubsub.subscribe(open.clone()).await;

        let batch = |sender: &AgentKeypair, payload: &[u8]| {
            let item = |topic: &str| V4BatchInputItem {
                topic_id: id(topic),
                item_created_at_secs: now,
                payload,
            };
            V4BatchEnvelope::seal(sender, now, &[item(&open), item(&store)])
                .expect("seal")
                .encode()
                .expect("encode")
        };
        let receiver = WireV4Receiver::default();
        let receive = async |sender: &AgentKeypair, payload: &[u8]| {
            let (completion, completed) = tokio::sync::oneshot::channel();
            let typed = DmTypedPayload {
                sender: sender.agent_id(),
                machine_id: MachineId([0x10; 32]),
                payload: payload.to_vec(),
                verified: true,
                trust_decision: None,
                received_at_unix_ms: now * 1000,
                request_id: [0x22; 16],
                completion: Some(completion),
            };
            let outcome = agent
                .handle_wire_v4_typed_delivery(&receiver, typed)
                .await
                .expect("verified");
            let counts = (
                outcome.deliveries.len(),
                outcome.deduplicated,
                outcome.revoked,
                outcome.undelivered,
            );
            (counts, completed.await.expect("completion"))
        };

        let from_member = batch(&member, b"from member");
        let (counts, completion) = receive(&member, &from_member).await;
        assert_eq!(counts, (1, 0, 0, 1), "the store item waits");
        assert!(completion.is_err(), "no ACK, so the sender retries");

        agent
            .replace_group_rosters_with_policy(vec![GroupGossipRoster {
                stable_group_id: group,
                metadata_topic: String::new(),
                active_agents: vec![member.agent_id()],
                restricted: true,
            }])
            .await;
        let (counts, completion) = receive(&member, &from_member).await;
        assert_eq!(counts, (1, 1, 0, 0), "the retry delivers the store item");
        assert_eq!(completion, Ok(DmTypedPayloadCompletion::Inserted));
        let received = store_sub.recv().await.expect("store item");
        assert_eq!(received.payload.as_ref(), b"from member");

        let (counts, _) = receive(&stranger, &batch(&stranger, b"from stranger")).await;
        assert_eq!(counts, (1, 0, 1, 0), "a non-member is refused for good");
        let stats = agent.gossip_group_delivery_stats().expect("gossip");
        assert_eq!(stats.leaf_push_refused, 2);
    }

    #[tokio::test]
    async fn handle_wire_v4_typed_delivery_enforces_durable_ack_dedupe_resync_and_self_send() {
        use std::time::Duration;
        use tokio::sync::oneshot;

        use crate::dm::DmError;
        use crate::dm_inbox::{DmTypedPayload, DmTypedPayloadCompletion};
        use crate::identity::MachineId;
        use crate::network::NetworkConfig;
        use crate::revocation::{RevocationSet, REVOCATION_CARRIER_V1};
        use crate::Agent;

        let dir = tempfile::tempdir().expect("tmpdir");
        let agent = Agent::builder()
            .with_identity_dir(dir.path())
            .with_machine_key(dir.path().join("machine.key"))
            .with_agent_key_path(dir.path().join("agent.key"))
            .with_user_key_path(dir.path().join("user.key"))
            .with_contact_store_path(dir.path().join("contacts.json"))
            .with_peer_cache_dir(dir.path().join("peers"))
            .with_network_config(NetworkConfig {
                bind_addr: Some("127.0.0.1:0".parse().expect("loopback")),
                bootstrap_nodes: Vec::new(),
                port_mapping_enabled: false,
                mdns_enabled: false,
                ..NetworkConfig::default()
            })
            .build()
            .await
            .expect("agent");

        let self_id = agent.agent_id();
        assert!(matches!(
            agent
                .send_v4_envelope(&self_id, test_topic(0x99), b"self")
                .await,
            Err(DmError::EnvelopeConstruction(_))
        ));
        assert!(matches!(
            agent
                .send_v4_batch(
                    &self_id,
                    &[V4BatchInputItem {
                        topic_id: test_topic(0x99),
                        item_created_at_secs: Agent::unix_timestamp_secs(),
                        payload: b"self-batch",
                    }],
                )
                .await,
            Err(DmError::EnvelopeConstruction(_))
        ));

        let alice = AgentKeypair::generate().expect("alice");
        let bob = AgentKeypair::generate().expect("bob");
        let now = Agent::unix_timestamp_secs();
        for kp in [&alice, &bob] {
            agent
                .identity_discovery_cache
                .write()
                .await
                .insert(kp.agent_id(), discovered(kp, now));
        }

        let make_typed = |sender: AgentId, verified: bool, payload: Vec<u8>| {
            let (tx, rx) = oneshot::channel();
            (
                DmTypedPayload {
                    sender,
                    machine_id: MachineId([0x10; 32]),
                    payload,
                    verified,
                    trust_decision: None,
                    received_at_unix_ms: now * 1000,
                    request_id: [0x22; 16],
                    completion: Some(tx),
                },
                rx,
            )
        };

        let receiver = WireV4Receiver::default();
        let topic_name = "v4-handler-test-topic";
        let topic_id = saorsa_gossip_types::TopicId::from_entity(topic_name.as_bytes());
        let env_wire = V4Envelope::seal(&alice, *topic_id.as_bytes(), now, b"hello-handler")
            .expect("seal")
            .encode()
            .expect("encode");

        let (typed_no_sub, rx_no_sub) = make_typed(alice.agent_id(), true, env_wire.clone());
        let no_sub_out = agent
            .handle_wire_v4_typed_delivery(&receiver, typed_no_sub)
            .await
            .expect("verified but undelivered");
        assert_eq!(no_sub_out.deliveries.len(), 0);
        assert_eq!(no_sub_out.undelivered, 1);
        assert!(rx_no_sub.await.expect("completion").is_err());

        let pubsub = agent.gossip_runtime.as_ref().expect("gossip").pubsub();
        let mut sub = pubsub.subscribe(topic_name.to_string()).await;

        let (typed_retry, rx_retry) = make_typed(alice.agent_id(), true, env_wire.clone());
        let retry_out = agent
            .handle_wire_v4_typed_delivery(&receiver, typed_retry)
            .await
            .expect("delivered after subscribe");
        assert_eq!(retry_out.deliveries.len(), 1);
        assert_eq!(retry_out.undelivered, 0);
        assert_eq!(
            rx_retry.await.expect("completion"),
            Ok(DmTypedPayloadCompletion::Inserted)
        );
        let msg = tokio::time::timeout(Duration::from_secs(1), sub.recv())
            .await
            .expect("recv")
            .expect("msg");
        assert_eq!(msg.payload.as_ref(), b"hello-handler");
        assert_eq!(msg.sender, Some(alice.agent_id()));
        assert!(msg.verified);
        assert!(msg.raw_envelope.is_none());

        let twin_batch = V4BatchEnvelope::seal(
            &alice,
            now,
            &[V4BatchInputItem {
                topic_id: *topic_id.as_bytes(),
                item_created_at_secs: now,
                payload: b"hello-handler",
            }],
        )
        .expect("seal twin")
        .encode()
        .expect("encode twin");
        let (typed_dup, rx_dup) = make_typed(alice.agent_id(), true, twin_batch);
        let dup_out = agent
            .handle_wire_v4_typed_delivery(&receiver, typed_dup)
            .await
            .expect("dup");
        assert_eq!(dup_out.deliveries.len(), 0);
        assert_eq!(dup_out.deduplicated, 1);
        assert_eq!(
            rx_dup.await.expect("completion"),
            Ok(DmTypedPayloadCompletion::Duplicate)
        );

        let bob_same_wire = V4Envelope::seal(&bob, *topic_id.as_bytes(), now, b"hello-handler")
            .expect("seal bob")
            .encode()
            .expect("encode bob");
        let (typed_bob, rx_bob) = make_typed(bob.agent_id(), true, bob_same_wire);
        let bob_out = agent
            .handle_wire_v4_typed_delivery(&receiver, typed_bob)
            .await
            .expect("bob independent dedupe");
        assert_eq!(bob_out.deliveries.len(), 1);
        assert_eq!(
            rx_bob.await.expect("completion"),
            Ok(DmTypedPayloadCompletion::Inserted)
        );
        let bob_msg = tokio::time::timeout(Duration::from_secs(1), sub.recv())
            .await
            .expect("bob recv")
            .expect("msg");
        assert_eq!(bob_msg.sender, Some(bob.agent_id()));

        let recovery_topic = crate::IDENTITY_ANNOUNCE_TOPIC;
        let recovery_id = saorsa_gossip_types::TopicId::from_entity(recovery_topic.as_bytes());
        let mut recovery_sub = pubsub.subscribe(recovery_topic.to_string()).await;
        {
            let mut rev = agent.revocation_set.write().await;
            *rev = RevocationSet::quarantined_carrier(REVOCATION_CARRIER_V1);
        }
        pubsub.set_revocation_set(std::sync::Arc::clone(&agent.revocation_set));

        let mixed_batch = V4BatchEnvelope::seal(
            &alice,
            now,
            &[
                V4BatchInputItem {
                    topic_id: *recovery_id.as_bytes(),
                    item_created_at_secs: now,
                    payload: b"recovery-item",
                },
                V4BatchInputItem {
                    topic_id: *topic_id.as_bytes(),
                    item_created_at_secs: now,
                    payload: b"normal-item-under-resync",
                },
            ],
        )
        .expect("seal mixed")
        .encode()
        .expect("encode mixed");
        let (typed_mixed_1, rx_mixed_1) = make_typed(alice.agent_id(), true, mixed_batch.clone());
        let mixed_out_1 = agent
            .handle_wire_v4_typed_delivery(&receiver, typed_mixed_1)
            .await
            .expect("mixed under resync");
        assert_eq!(mixed_out_1.deliveries.len(), 1);
        assert_eq!(mixed_out_1.undelivered, 1);
        assert!(rx_mixed_1.await.expect("completion").is_err());
        let rec_msg = tokio::time::timeout(Duration::from_secs(1), recovery_sub.recv())
            .await
            .expect("recovery recv")
            .expect("msg");
        assert_eq!(rec_msg.payload.as_ref(), b"recovery-item");

        {
            let mut rev = agent.revocation_set.write().await;
            *rev = RevocationSet::new();
        }
        let (typed_mixed_2, rx_mixed_2) = make_typed(alice.agent_id(), true, mixed_batch);
        let mixed_out_2 = agent
            .handle_wire_v4_typed_delivery(&receiver, typed_mixed_2)
            .await
            .expect("mixed post resync");
        assert_eq!(mixed_out_2.deduplicated, 1);
        assert_eq!(mixed_out_2.deliveries.len(), 1);
        assert_eq!(
            mixed_out_2.deliveries[0].payload,
            b"normal-item-under-resync"
        );
        assert_eq!(mixed_out_2.undelivered, 0);
        assert_eq!(
            rx_mixed_2.await.expect("completion"),
            Ok(DmTypedPayloadCompletion::Inserted)
        );
        let norm_msg = tokio::time::timeout(Duration::from_secs(1), sub.recv())
            .await
            .expect("norm recv")
            .expect("msg");
        assert_eq!(norm_msg.payload.as_ref(), b"normal-item-under-resync");

        let (typed_bad, rx_bad) = make_typed(alice.agent_id(), true, b"BADPFX".to_vec());
        assert_eq!(
            agent
                .handle_wire_v4_typed_delivery(&receiver, typed_bad)
                .await,
            Err(WireV4Error::BadPrefix)
        );
        assert!(rx_bad.await.expect("completion").is_err());
    }
}
