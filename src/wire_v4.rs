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

use std::io::{Read, Write};

use ant_quic::crypto::raw_public_keys::pqc::{
    sign_with_ml_dsa, verify_with_ml_dsa, MlDsaSignature,
};
use ant_quic::MlDsaPublicKey;
use flate2::{read::DeflateDecoder, write::DeflateEncoder, Compression};
use serde::{Deserialize, Serialize};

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
    }
}
