//! Pure-PQC Binary V4 codecs for [`GroupCard`] (`X0XGC4`) and
//! [`GroupPublicMessage`] (`X0XPM4`) for Wave 4 (`#2188` Slice 4, `A07`).
//!
//! Eliminates hex-in-JSON and base64-in-JSON inflation on ML-DSA-65 public keys
//! (3,904 B hex -> 1,952 B raw), ML-DSA-65 signatures (6,618 B hex -> 3,309 B
//! raw), 32-byte hashes/IDs (64 B hex -> 32 B raw), and rider delegations —
//! cutting wire size by ~50% while preserving exact struct round-trip equality
//! and existing cryptographic signatures (`GroupCard::verify_signature`,
//! `GroupPublicMessage::verify_signature`).
//!
//! Framing obeys ADR 0085 exact-body-consumption (trailing bytes rejected on
//! both uncompressed and Deflate-compressed bodies) with strict wire and
//! decompressed size caps.

use std::io::{Read, Write};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use flate2::{read::DeflateDecoder, write::DeflateEncoder, Compression};
use serde::{Deserialize, Serialize};

use crate::groups::directory::GroupCard;
use crate::groups::policy::{
    GroupAdmission, GroupConfidentiality, GroupDiscoverability, GroupPolicySummary,
    GroupReadAccess, GroupWriteAccess,
};
use crate::groups::public_message::{
    GroupPublicMessage, GroupPublicMessageKind, RiderDelegation, RiderProvenance,
};
use crate::identity::UserId;

/// Wire prefix for a binary V4 [`GroupCard`] frame.
pub const GROUP_CARD_V4_PREFIX: &[u8] = b"X0XGC4";

/// Wire prefix for a binary V4 [`GroupPublicMessage`] frame.
pub const GROUP_PUBLIC_MESSAGE_V4_PREFIX: &[u8] = b"X0XPM4";

/// Wire prefix for a binary V4 [`GroupCertFetchResponseV4`] frame.
pub const GROUP_CERT_FETCH_RESPONSE_V4_PREFIX: &[u8] = b"X0XCF4";

/// Current binary V4 group codec version byte.
pub const GROUP_WIRE_V4_VERSION: u8 = 4;

/// Maximum serialized wire size of a V4 [`GroupCard`] frame (128 KiB).
pub const MAX_GROUP_CARD_V4_WIRE_BYTES: usize = 128 * 1024;

/// Maximum decompressed size of a V4 [`GroupCard`] payload (256 KiB).
pub const MAX_GROUP_CARD_V4_DECOMPRESSED_BYTES: usize = 256 * 1024;

/// Maximum serialized wire size of a V4 [`GroupPublicMessage`] frame (256 KiB).
pub const MAX_GROUP_PUBLIC_MSG_V4_WIRE_BYTES: usize = 256 * 1024;

/// Maximum decompressed size of a V4 [`GroupPublicMessage`] payload (512 KiB).
pub const MAX_GROUP_PUBLIC_MSG_V4_DECOMPRESSED_BYTES: usize = 512 * 1024;

/// Maximum serialized wire size of a V4 [`GroupCertFetchResponseV4`] frame (32 KiB).
pub const MAX_GROUP_CERT_FETCH_V4_WIRE_BYTES: usize = 32 * 1024;

/// Maximum decompressed size of a V4 [`GroupCertFetchResponseV4`] payload (64 KiB).
pub const MAX_GROUP_CERT_FETCH_V4_DECOMPRESSED_BYTES: usize = 64 * 1024;

const ENCODING_RAW: u8 = 0;
const ENCODING_DEFLATE: u8 = 1;
const COMPRESSION_MIN_SAVINGS_BYTES: usize = 8;

/// Errors produced while encoding or decoding binary V4 group wire frames.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GroupWireV4Error {
    /// Wire frame exceeded the maximum permitted byte length.
    #[error("group V4 wire frame exceeds maximum size ({0} bytes)")]
    WireTooLarge(usize),

    /// Wire frame did not start with the expected 6-byte magic prefix.
    #[error("invalid group V4 wire prefix")]
    InvalidPrefix,

    /// Wire frame carried an unsupported version byte.
    #[error("unsupported group V4 wire version {0}")]
    UnsupportedVersion(u8),

    /// Wire frame carried an unrecognized payload encoding byte.
    #[error("unsupported group V4 payload encoding {0}")]
    UnsupportedEncoding(u8),

    /// Deflate decompression failed.
    #[error("group V4 deflate decode failed: {0}")]
    DecompressFailed(String),

    /// Decompressed payload exceeded the maximum permitted byte length.
    #[error("group V4 decompressed payload exceeds maximum size")]
    DecompressedTooLarge,

    /// Trailing bytes remained after canonical decoding (ADR 0085).
    #[error("group V4 wire frame contains {0} trailing byte(s)")]
    TrailingBytes(usize),

    /// `postcard` serialization or deserialization failed.
    #[error("group V4 postcard codec failed: {0}")]
    Postcard(String),

    /// JSON fallback deserialization failed in `decode_wire`.
    #[error("group wire JSON decode failed: {0}")]
    Json(String),

    /// Refused to encode an unknown future policy variant (`#1604` fail-closed).
    #[error("cannot encode unknown group policy variant")]
    UnknownPolicyVariant,

    /// Encountered an unrecognized `GroupPublicMessageKind` discriminant byte.
    #[error("unsupported group public message kind tag {0}")]
    UnsupportedMessageKind(u8),

    /// Card carries delegation or delegation_floor, which X0XGC4 cannot encode
    /// without stripping; use JSON (`serde_json`).
    #[error("group card with delegation or delegation_floor must be encoded as JSON")]
    RequiresJsonEncoding,
}

/// Lossless compact representation of a hex string: stores raw binary bytes
/// when the input is canonical lowercase hex, or falls back to verbatim UTF-8
/// so every possible string round-trips bit-for-bit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum CompactHex {
    Raw(Vec<u8>),
    Text(String),
}

impl CompactHex {
    fn from_string(s: &str) -> Self {
        if !s.is_empty() && s.len().is_multiple_of(2) {
            if let Ok(raw) = hex::decode(s) {
                if hex::encode(&raw) == s {
                    return Self::Raw(raw);
                }
            }
        }
        Self::Text(s.to_owned())
    }

    fn into_string(self) -> String {
        match self {
            Self::Raw(raw) => hex::encode(raw),
            Self::Text(s) => s,
        }
    }
}

/// Lossless compact representation of a standard base64 string.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum CompactBase64 {
    Raw(Vec<u8>),
    Text(String),
}

impl CompactBase64 {
    fn from_string(s: &str) -> Self {
        if !s.is_empty() {
            if let Ok(raw) = BASE64_STANDARD.decode(s) {
                if BASE64_STANDARD.encode(&raw) == s {
                    return Self::Raw(raw);
                }
            }
        }
        Self::Text(s.to_owned())
    }

    fn into_string(self) -> String {
        match self {
            Self::Raw(raw) => BASE64_STANDARD.encode(raw),
            Self::Text(s) => s,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum WireAdmission {
    InviteOnly,
    RequestAccess,
    OpenJoin,
    OwnerCertified([u8; 32]),
    FutureTag(u8),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct WirePolicySummary {
    discoverability: u8,
    admission: WireAdmission,
    confidentiality: u8,
    read_access: u8,
    write_access: u8,
}

impl WirePolicySummary {
    fn from_policy(p: &GroupPolicySummary) -> Result<Self, GroupWireV4Error> {
        let discoverability = match p.discoverability {
            GroupDiscoverability::Hidden => 0,
            GroupDiscoverability::ListedToContacts => 1,
            GroupDiscoverability::PublicDirectory => 2,
            GroupDiscoverability::Unknown => return Err(GroupWireV4Error::UnknownPolicyVariant),
        };
        let admission = match p.admission {
            GroupAdmission::InviteOnly => WireAdmission::InviteOnly,
            GroupAdmission::RequestAccess => WireAdmission::RequestAccess,
            GroupAdmission::OpenJoin => WireAdmission::OpenJoin,
            GroupAdmission::OwnerCertified(uid) => WireAdmission::OwnerCertified(uid.0),
            GroupAdmission::Unknown => return Err(GroupWireV4Error::UnknownPolicyVariant),
        };
        let confidentiality = match p.confidentiality {
            GroupConfidentiality::MlsEncrypted => 0,
            GroupConfidentiality::SignedPublic => 1,
            GroupConfidentiality::Unknown => return Err(GroupWireV4Error::UnknownPolicyVariant),
        };
        let read_access = match p.read_access {
            GroupReadAccess::MembersOnly => 0,
            GroupReadAccess::Public => 1,
            GroupReadAccess::Unknown => return Err(GroupWireV4Error::UnknownPolicyVariant),
        };
        let write_access = match p.write_access {
            GroupWriteAccess::MembersOnly => 0,
            GroupWriteAccess::ModeratedPublic => 1,
            GroupWriteAccess::AdminOnly => 2,
            GroupWriteAccess::Unknown => return Err(GroupWireV4Error::UnknownPolicyVariant),
        };
        Ok(Self {
            discoverability,
            admission,
            confidentiality,
            read_access,
            write_access,
        })
    }

    fn into_policy(self) -> Result<GroupPolicySummary, GroupWireV4Error> {
        let discoverability = match self.discoverability {
            0 => GroupDiscoverability::Hidden,
            1 => GroupDiscoverability::ListedToContacts,
            2 => GroupDiscoverability::PublicDirectory,
            _ => return Err(GroupWireV4Error::UnknownPolicyVariant),
        };
        let admission = match self.admission {
            WireAdmission::InviteOnly => GroupAdmission::InviteOnly,
            WireAdmission::RequestAccess => GroupAdmission::RequestAccess,
            WireAdmission::OpenJoin => GroupAdmission::OpenJoin,
            WireAdmission::OwnerCertified(bytes) => GroupAdmission::OwnerCertified(UserId(bytes)),
            WireAdmission::FutureTag(_) => return Err(GroupWireV4Error::UnknownPolicyVariant),
        };
        let confidentiality = match self.confidentiality {
            0 => GroupConfidentiality::MlsEncrypted,
            1 => GroupConfidentiality::SignedPublic,
            _ => return Err(GroupWireV4Error::UnknownPolicyVariant),
        };
        let read_access = match self.read_access {
            0 => GroupReadAccess::MembersOnly,
            1 => GroupReadAccess::Public,
            _ => return Err(GroupWireV4Error::UnknownPolicyVariant),
        };
        let write_access = match self.write_access {
            0 => GroupWriteAccess::MembersOnly,
            1 => GroupWriteAccess::ModeratedPublic,
            2 => GroupWriteAccess::AdminOnly,
            _ => return Err(GroupWireV4Error::UnknownPolicyVariant),
        };
        Ok(GroupPolicySummary {
            discoverability,
            admission,
            confidentiality,
            read_access,
            write_access,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct WireGroupCardV4 {
    group_id: CompactHex,
    name: String,
    description: String,
    avatar_url: Option<String>,
    banner_url: Option<String>,
    tags: Vec<String>,
    policy_summary: WirePolicySummary,
    owner_agent_id: CompactHex,
    admin_count: u32,
    member_count: u32,
    created_at: u64,
    updated_at: u64,
    request_access_enabled: bool,
    metadata_topic: Option<String>,
    revision: u64,
    state_hash: CompactHex,
    prev_state_hash: Option<CompactHex>,
    issued_at: u64,
    expires_at: u64,
    authority_agent_id: CompactHex,
    authority_public_key: CompactHex,
    withdrawn: bool,
    signature: CompactHex,
}

impl WireGroupCardV4 {
    fn from_card(card: &GroupCard) -> Result<Self, GroupWireV4Error> {
        if card.delegation.is_some()
            || card.delegation_floor.is_some()
            || card.creation_nonce.is_some()
        {
            return Err(GroupWireV4Error::RequiresJsonEncoding);
        }
        Ok(Self {
            group_id: CompactHex::from_string(&card.group_id),
            name: card.name.clone(),
            description: card.description.clone(),
            avatar_url: card.avatar_url.clone(),
            banner_url: card.banner_url.clone(),
            tags: card.tags.clone(),
            policy_summary: WirePolicySummary::from_policy(&card.policy_summary)?,
            owner_agent_id: CompactHex::from_string(&card.owner_agent_id),
            admin_count: card.admin_count,
            member_count: card.member_count,
            created_at: card.created_at,
            updated_at: card.updated_at,
            request_access_enabled: card.request_access_enabled,
            metadata_topic: card.metadata_topic.clone(),
            revision: card.revision,
            state_hash: CompactHex::from_string(&card.state_hash),
            prev_state_hash: card.prev_state_hash.as_deref().map(CompactHex::from_string),
            issued_at: card.issued_at,
            expires_at: card.expires_at,
            authority_agent_id: CompactHex::from_string(&card.authority_agent_id),
            authority_public_key: CompactHex::from_string(&card.authority_public_key),
            withdrawn: card.withdrawn,
            signature: CompactHex::from_string(&card.signature),
        })
    }

    fn into_card(self) -> Result<GroupCard, GroupWireV4Error> {
        Ok(GroupCard {
            group_id: self.group_id.into_string(),
            name: self.name,
            description: self.description,
            avatar_url: self.avatar_url,
            banner_url: self.banner_url,
            tags: self.tags,
            policy_summary: self.policy_summary.into_policy()?,
            owner_agent_id: self.owner_agent_id.into_string(),
            admin_count: self.admin_count,
            member_count: self.member_count,
            created_at: self.created_at,
            updated_at: self.updated_at,
            request_access_enabled: self.request_access_enabled,
            metadata_topic: self.metadata_topic,
            revision: self.revision,
            state_hash: self.state_hash.into_string(),
            prev_state_hash: self.prev_state_hash.map(CompactHex::into_string),
            issued_at: self.issued_at,
            expires_at: self.expires_at,
            authority_agent_id: self.authority_agent_id.into_string(),
            authority_public_key: self.authority_public_key.into_string(),
            withdrawn: self.withdrawn,
            signature: self.signature.into_string(),
            delegation: None,
            delegation_floor: None,
            creation_nonce: None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct WireRiderDelegation {
    cert: CompactBase64,
    payload: CompactBase64,
    signature: CompactHex,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct WireRiderProvenance {
    sub_agent_id: CompactHex,
    rider_token_id: u64,
    rider_token_hash: CompactHex,
    scope: CompactHex,
    delegation: WireRiderDelegation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct WireGroupPublicMessageV4 {
    group_id: CompactHex,
    state_hash_at_send: CompactHex,
    revision_at_send: u64,
    author_agent_id: CompactHex,
    author_public_key: CompactHex,
    author_user_id: Option<CompactHex>,
    kind: u8,
    body: String,
    timestamp: u64,
    thread_root: Option<CompactHex>,
    thread_parent: Option<CompactHex>,
    mentions: Vec<CompactHex>,
    delegation_digest: Option<CompactHex>,
    rider_provenance: Option<WireRiderProvenance>,
    signature: CompactHex,
}

impl WireGroupPublicMessageV4 {
    fn from_message(msg: &GroupPublicMessage) -> Self {
        let kind = match msg.kind {
            GroupPublicMessageKind::Chat => 0,
            GroupPublicMessageKind::Announcement => 1,
            GroupPublicMessageKind::Delegation => 2,
        };
        let rider_provenance = msg.rider_provenance.as_ref().map(|r| WireRiderProvenance {
            sub_agent_id: CompactHex::from_string(&r.sub_agent_id),
            rider_token_id: r.rider_token_id,
            rider_token_hash: CompactHex::from_string(&r.rider_token_hash),
            scope: CompactHex::from_string(&r.scope),
            delegation: WireRiderDelegation {
                cert: CompactBase64::from_string(&r.delegation.cert_b64),
                payload: CompactBase64::from_string(&r.delegation.payload_b64),
                signature: CompactHex::from_string(&r.delegation.signature),
            },
        });
        Self {
            group_id: CompactHex::from_string(&msg.group_id),
            state_hash_at_send: CompactHex::from_string(&msg.state_hash_at_send),
            revision_at_send: msg.revision_at_send,
            author_agent_id: CompactHex::from_string(&msg.author_agent_id),
            author_public_key: CompactHex::from_string(&msg.author_public_key),
            author_user_id: msg.author_user_id.as_deref().map(CompactHex::from_string),
            kind,
            body: msg.body.clone(),
            timestamp: msg.timestamp,
            thread_root: msg.thread_root.as_deref().map(CompactHex::from_string),
            thread_parent: msg.thread_parent.as_deref().map(CompactHex::from_string),
            mentions: msg
                .mentions
                .iter()
                .map(|m| CompactHex::from_string(m))
                .collect(),
            delegation_digest: msg
                .delegation_digest
                .as_deref()
                .map(CompactHex::from_string),
            rider_provenance,
            signature: CompactHex::from_string(&msg.signature),
        }
    }

    fn into_message(self) -> Result<GroupPublicMessage, GroupWireV4Error> {
        let kind = match self.kind {
            0 => GroupPublicMessageKind::Chat,
            1 => GroupPublicMessageKind::Announcement,
            2 => GroupPublicMessageKind::Delegation,
            other => return Err(GroupWireV4Error::UnsupportedMessageKind(other)),
        };
        let rider_provenance = self.rider_provenance.map(|r| RiderProvenance {
            sub_agent_id: r.sub_agent_id.into_string(),
            rider_token_id: r.rider_token_id,
            rider_token_hash: r.rider_token_hash.into_string(),
            scope: r.scope.into_string(),
            delegation: RiderDelegation {
                cert_b64: r.delegation.cert.into_string(),
                payload_b64: r.delegation.payload.into_string(),
                signature: r.delegation.signature.into_string(),
            },
        });
        Ok(GroupPublicMessage {
            group_id: self.group_id.into_string(),
            state_hash_at_send: self.state_hash_at_send.into_string(),
            revision_at_send: self.revision_at_send,
            author_agent_id: self.author_agent_id.into_string(),
            author_public_key: self.author_public_key.into_string(),
            author_user_id: self.author_user_id.map(CompactHex::into_string),
            kind,
            body: self.body,
            timestamp: self.timestamp,
            thread_root: self.thread_root.map(CompactHex::into_string),
            thread_parent: self.thread_parent.map(CompactHex::into_string),
            mentions: self
                .mentions
                .into_iter()
                .map(CompactHex::into_string)
                .collect(),
            delegation_digest: self.delegation_digest.map(CompactHex::into_string),
            rider_provenance,
            signature: self.signature.into_string(),
        })
    }
}

pub(crate) fn encode_framed<T: Serialize>(
    prefix: &[u8],
    value: &T,
    max_wire_bytes: usize,
    max_decompressed_bytes: usize,
) -> Result<Vec<u8>, GroupWireV4Error> {
    let raw = postcard::to_stdvec(value).map_err(|e| GroupWireV4Error::Postcard(e.to_string()))?;
    if raw.len() > max_decompressed_bytes {
        return Err(GroupWireV4Error::DecompressedTooLarge);
    }
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::fast());
    let (encoding_tag, body) = if encoder.write_all(&raw).is_ok() {
        match encoder.finish() {
            Ok(compressed) if compressed.len() + COMPRESSION_MIN_SAVINGS_BYTES <= raw.len() => {
                (ENCODING_DEFLATE, compressed)
            }
            _ => (ENCODING_RAW, raw),
        }
    } else {
        (ENCODING_RAW, raw)
    };

    let total_len = prefix.len() + 2 + body.len();
    if total_len > max_wire_bytes {
        return Err(GroupWireV4Error::WireTooLarge(total_len));
    }
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(prefix);
    out.push(GROUP_WIRE_V4_VERSION);
    out.push(encoding_tag);
    out.extend_from_slice(&body);
    Ok(out)
}

pub(crate) fn decode_framed<T: for<'de> Deserialize<'de>>(
    prefix: &[u8],
    bytes: &[u8],
    max_wire_bytes: usize,
    max_decompressed_bytes: usize,
) -> Result<T, GroupWireV4Error> {
    if bytes.len() > max_wire_bytes {
        return Err(GroupWireV4Error::WireTooLarge(bytes.len()));
    }
    let rest = bytes
        .strip_prefix(prefix)
        .ok_or(GroupWireV4Error::InvalidPrefix)?;
    let (&version, rest) = rest.split_first().ok_or(GroupWireV4Error::InvalidPrefix)?;
    if version != GROUP_WIRE_V4_VERSION {
        return Err(GroupWireV4Error::UnsupportedVersion(version));
    }
    let (&encoding, body) = rest.split_first().ok_or(GroupWireV4Error::InvalidPrefix)?;

    let decompressed_owned;
    let payload: &[u8] = match encoding {
        ENCODING_RAW => {
            if body.len() > max_decompressed_bytes {
                return Err(GroupWireV4Error::DecompressedTooLarge);
            }
            body
        }
        ENCODING_DEFLATE => {
            let mut decoder = DeflateDecoder::new(body);
            let mut buf = Vec::new();
            decoder
                .by_ref()
                .take((max_decompressed_bytes + 1) as u64)
                .read_to_end(&mut buf)
                .map_err(|e| GroupWireV4Error::DecompressFailed(e.to_string()))?;
            if buf.len() > max_decompressed_bytes {
                return Err(GroupWireV4Error::DecompressedTooLarge);
            }
            let consumed = decoder.total_in() as usize;
            if consumed != body.len() {
                return Err(GroupWireV4Error::TrailingBytes(
                    body.len().saturating_sub(consumed),
                ));
            }
            decompressed_owned = buf;
            &decompressed_owned
        }
        other => return Err(GroupWireV4Error::UnsupportedEncoding(other)),
    };

    let (decoded, trailing): (T, &[u8]) = postcard::take_from_bytes(payload)
        .map_err(|e| GroupWireV4Error::Postcard(e.to_string()))?;
    if !trailing.is_empty() {
        return Err(GroupWireV4Error::TrailingBytes(trailing.len()));
    }
    Ok(decoded)
}

impl GroupCard {
    /// Encode this [`GroupCard`] for the wire: binary V4 (`X0XGC4`) when
    /// neither `delegation` nor `delegation_floor` is set (byte-identical to
    /// [`Self::encode_v4`]), or a single JSON frame when either is present.
    #[cfg(test)]
    pub(crate) fn encode_wire(&self) -> Result<Vec<u8>, GroupWireV4Error> {
        if self.delegation.is_some()
            || self.delegation_floor.is_some()
            || self.creation_nonce.is_some()
        {
            crate::wire_compat::reject_unknown("GroupCard", self).map_err(|e| match e {
                crate::wire_compat::WireDecodeError::UnknownVariant { .. } => {
                    GroupWireV4Error::UnknownPolicyVariant
                }
                crate::wire_compat::WireDecodeError::Malformed { detail, .. } => {
                    GroupWireV4Error::Json(detail)
                }
            })?;
            let bytes =
                serde_json::to_vec(self).map_err(|e| GroupWireV4Error::Json(e.to_string()))?;
            if bytes.len() > MAX_GROUP_CARD_V4_WIRE_BYTES {
                return Err(GroupWireV4Error::WireTooLarge(bytes.len()));
            }
            return Ok(bytes);
        }
        self.encode_v4()
    }

    /// Encode this [`GroupCard`] into a Pure-PQC binary V4 (`X0XGC4`) frame.
    pub fn encode_v4(&self) -> Result<Vec<u8>, GroupWireV4Error> {
        let wire = WireGroupCardV4::from_card(self)?;
        encode_framed(
            GROUP_CARD_V4_PREFIX,
            &wire,
            MAX_GROUP_CARD_V4_WIRE_BYTES,
            MAX_GROUP_CARD_V4_DECOMPRESSED_BYTES,
        )
    }

    /// Strictly decode a binary V4 (`X0XGC4`) [`GroupCard`] frame (ADR 0085).
    pub fn decode_v4(bytes: &[u8]) -> Result<Self, GroupWireV4Error> {
        let wire: WireGroupCardV4 = decode_framed(
            GROUP_CARD_V4_PREFIX,
            bytes,
            MAX_GROUP_CARD_V4_WIRE_BYTES,
            MAX_GROUP_CARD_V4_DECOMPRESSED_BYTES,
        )?;
        wire.into_card()
    }

    /// Decode a [`GroupCard`] from either binary V4 (`X0XGC4`) or legacy JSON.
    ///
    /// Frames starting with `X0XGC4` fail closed and never fall back to JSON.
    pub fn decode_wire(bytes: &[u8]) -> Result<Self, GroupWireV4Error> {
        if bytes.starts_with(GROUP_CARD_V4_PREFIX) {
            return Self::decode_v4(bytes);
        }
        let card: Self =
            serde_json::from_slice(bytes).map_err(|e| GroupWireV4Error::Json(e.to_string()))?;
        crate::wire_compat::reject_unknown("GroupCard", card).map_err(|e| match e {
            crate::wire_compat::WireDecodeError::UnknownVariant { .. } => {
                GroupWireV4Error::UnknownPolicyVariant
            }
            crate::wire_compat::WireDecodeError::Malformed { detail, .. } => {
                GroupWireV4Error::Json(detail)
            }
        })
    }
}

impl GroupPublicMessage {
    /// Encode this [`GroupPublicMessage`] into a Pure-PQC binary V4 (`X0XPM4`) frame.
    pub fn encode_v4(&self) -> Result<Vec<u8>, GroupWireV4Error> {
        let wire = WireGroupPublicMessageV4::from_message(self);
        encode_framed(
            GROUP_PUBLIC_MESSAGE_V4_PREFIX,
            &wire,
            MAX_GROUP_PUBLIC_MSG_V4_WIRE_BYTES,
            MAX_GROUP_PUBLIC_MSG_V4_DECOMPRESSED_BYTES,
        )
    }

    /// Strictly decode a binary V4 (`X0XPM4`) [`GroupPublicMessage`] frame (ADR 0085).
    pub fn decode_v4(bytes: &[u8]) -> Result<Self, GroupWireV4Error> {
        let wire: WireGroupPublicMessageV4 = decode_framed(
            GROUP_PUBLIC_MESSAGE_V4_PREFIX,
            bytes,
            MAX_GROUP_PUBLIC_MSG_V4_WIRE_BYTES,
            MAX_GROUP_PUBLIC_MSG_V4_DECOMPRESSED_BYTES,
        )?;
        wire.into_message()
    }

    /// Decode a [`GroupPublicMessage`] from either binary V4 (`X0XPM4`) or legacy JSON.
    ///
    /// Frames starting with `X0XPM4` fail closed and never fall back to JSON.
    pub fn decode_wire(bytes: &[u8]) -> Result<Self, GroupWireV4Error> {
        if bytes.starts_with(GROUP_PUBLIC_MESSAGE_V4_PREFIX) {
            return Self::decode_v4(bytes);
        }
        serde_json::from_slice(bytes).map_err(|e| GroupWireV4Error::Json(e.to_string()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct WireGroupCertFetchResponseV4 {
    group_id: CompactHex,
    cert_digest: [u8; 32],
    cert_bincode: Vec<u8>,
}

/// Pure-PQC binary V4 (`X0XCF4`) group-scoped roster certificate fetch response.
///
/// Replaces the legacy ~34 KiB double-encoded (`base64(json(AgentCertificate))`)
/// response with a compact ~7.3 KiB `postcard` frame (~79% smaller) carrying the canonical
/// `bincode(AgentCertificate)` bytes directly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupCertFetchResponseV4 {
    /// Stable group identifier.
    pub group_id: String,
    /// `blake3(bincode(cert))` roster-seat certificate digest.
    pub cert_digest: [u8; 32],
    /// Canonical `bincode` serialization of the verified [`crate::identity::AgentCertificate`].
    pub cert_bincode: Vec<u8>,
}

impl GroupCertFetchResponseV4 {
    /// Encode into a Pure-PQC binary V4 (`X0XCF4`) frame.
    pub fn encode_v4(&self) -> Result<Vec<u8>, GroupWireV4Error> {
        let wire = WireGroupCertFetchResponseV4 {
            group_id: CompactHex::from_string(&self.group_id),
            cert_digest: self.cert_digest,
            cert_bincode: self.cert_bincode.clone(),
        };
        encode_framed(
            GROUP_CERT_FETCH_RESPONSE_V4_PREFIX,
            &wire,
            MAX_GROUP_CERT_FETCH_V4_WIRE_BYTES,
            MAX_GROUP_CERT_FETCH_V4_DECOMPRESSED_BYTES,
        )
    }

    /// Strictly decode a binary V4 (`X0XCF4`) certificate fetch response (ADR 0085).
    pub fn decode_v4(bytes: &[u8]) -> Result<Self, GroupWireV4Error> {
        let wire: WireGroupCertFetchResponseV4 = decode_framed(
            GROUP_CERT_FETCH_RESPONSE_V4_PREFIX,
            bytes,
            MAX_GROUP_CERT_FETCH_V4_WIRE_BYTES,
            MAX_GROUP_CERT_FETCH_V4_DECOMPRESSED_BYTES,
        )?;
        Ok(Self {
            group_id: wire.group_id.into_string(),
            cert_digest: wire.cert_digest,
            cert_bincode: wire.cert_bincode,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::groups::policy::GroupPolicyPreset;
    use crate::identity::AgentKeypair;

    fn sample_signed_card() -> GroupCard {
        let kp = AgentKeypair::generate().expect("keypair");
        let agent_hex = hex::encode(kp.agent_id().as_bytes());
        let mut card = GroupCard {
            group_id: hex::encode([0x11u8; 32]),
            name: "Wave 4 Binary Codec Group".to_string(),
            description: "Compact binary V4 group directory card without hex-in-JSON inflation."
                .to_string(),
            avatar_url: Some("https://example.invalid/avatar.png".to_string()),
            banner_url: None,
            tags: vec!["pqc".to_string(), "wave4".to_string(), "gossip".to_string()],
            policy_summary: GroupPolicySummary::from(&GroupPolicyPreset::PublicOpen.to_policy()),
            owner_agent_id: agent_hex.clone(),
            admin_count: 1,
            member_count: 42,
            created_at: 1_700_000_000_000,
            updated_at: 1_700_000_123_000,
            request_access_enabled: false,
            metadata_topic: Some("x0x.group.1111.meta".to_string()),
            revision: 7,
            state_hash: hex::encode([0x22u8; 32]),
            prev_state_hash: Some(hex::encode([0x21u8; 32])),
            issued_at: 1_700_000_123_000,
            expires_at: 1_700_086_523_000,
            authority_agent_id: agent_hex,
            authority_public_key: String::new(),
            withdrawn: false,
            signature: String::new(),
            delegation: None,
            delegation_floor: None,
            creation_nonce: None,
        };
        card.sign(&kp).expect("sign card");
        card
    }

    fn sample_signed_public_message() -> GroupPublicMessage {
        let kp = AgentKeypair::generate().expect("keypair");
        let group_id = hex::encode([0x33u8; 32]);
        let rider = Some(RiderProvenance {
            sub_agent_id: hex::encode([0x66u8; 32]),
            rider_token_id: 9,
            rider_token_hash: hex::encode([0x77u8; 32]),
            scope: group_id.clone(),
            delegation: RiderDelegation {
                cert_b64: BASE64_STANDARD.encode(vec![0xABu8; 512]),
                payload_b64: BASE64_STANDARD.encode(vec![0xCDu8; 128]),
                signature: hex::encode(vec![0xEFu8; 3_309]),
            },
        });
        GroupPublicMessage::sign(
            group_id,
            hex::encode([0x44u8; 32]),
            12,
            &kp,
            Some(hex::encode([0x55u8; 32])),
            GroupPublicMessageKind::Chat,
            "Hello Wave 4 pure-PQC binary V4 group public message!".to_string(),
            1_700_000_500_000,
            Some(hex::encode([0x88u8; 32])),
            Some(hex::encode([0x89u8; 32])),
            rider,
        )
        .expect("sign public message")
    }

    #[test]
    fn group_card_v4_cuts_wire_size_by_nearly_half_and_preserves_signature() {
        let card = sample_signed_card();
        card.verify_signature().expect("original card verifies");

        let json_bytes = serde_json::to_vec(&card).expect("json");
        let v4_bytes = card.encode_v4().expect("v4 encode");
        assert!(
            v4_bytes.len() * 100 < json_bytes.len() * 60,
            "expected V4 ({}) < 60% of JSON ({})",
            v4_bytes.len(),
            json_bytes.len()
        );

        let decoded = GroupCard::decode_wire(&v4_bytes).expect("decode_wire v4");
        assert_eq!(decoded, card);
        decoded
            .verify_signature()
            .expect("decoded V4 card verifies");

        let decoded_json = GroupCard::decode_wire(&json_bytes).expect("decode_wire json");
        assert_eq!(decoded_json, card);
    }

    #[test]
    fn group_card_v4_round_trips_owner_certified_policy_and_rejects_unknown_on_encode() {
        let mut card = sample_signed_card();
        card.policy_summary.admission = GroupAdmission::OwnerCertified(UserId([0x99u8; 32]));
        let v4 = card.encode_v4().expect("encode owner-certified");
        assert_eq!(GroupCard::decode_v4(&v4).expect("decode"), card);

        card.policy_summary.discoverability = GroupDiscoverability::Unknown;
        assert_eq!(
            card.encode_v4(),
            Err(GroupWireV4Error::UnknownPolicyVariant)
        );
    }

    #[test]
    fn group_public_message_v4_cuts_wire_size_and_preserves_verification() {
        let kp = AgentKeypair::generate().expect("keypair");
        let signed = GroupPublicMessage::sign(
            hex::encode([0x33u8; 32]),
            hex::encode([0x44u8; 32]),
            5,
            &kp,
            None,
            GroupPublicMessageKind::Announcement,
            "Wave 4 announcement payload".to_string(),
            1_700_000_500_000,
            None,
            None,
            None,
        )
        .expect("sign");
        signed.verify_signature().expect("original verifies");

        let json_bytes = serde_json::to_vec(&signed).expect("json");
        let v4_bytes = signed.encode_v4().expect("v4 encode");
        assert!(
            v4_bytes.len() * 100 < json_bytes.len() * 60,
            "expected V4 ({}) < 60% of JSON ({})",
            v4_bytes.len(),
            json_bytes.len()
        );

        let decoded = GroupPublicMessage::decode_wire(&v4_bytes).expect("decode v4");
        assert_eq!(decoded, signed);
        decoded.verify_signature().expect("decoded V4 verifies");

        let with_rider = sample_signed_public_message();
        let rider_v4 = with_rider.encode_v4().expect("encode rider");
        let decoded_rider = GroupPublicMessage::decode_wire(&rider_v4).expect("decode rider");
        assert_eq!(decoded_rider, with_rider);
        decoded_rider
            .verify_signature()
            .expect("rider message verifies");
    }

    #[test]
    fn v4_decoders_enforce_adr0085_trailing_bytes_and_fail_closed_without_json_fallback() {
        let card = sample_signed_card();
        let mut v4 = card.encode_v4().expect("encode");
        v4.push(0xFF);
        assert!(matches!(
            GroupCard::decode_wire(&v4),
            Err(GroupWireV4Error::TrailingBytes(_))
        ));

        let mut bad_ver = card.encode_v4().expect("encode");
        bad_ver[6] = 99;
        assert_eq!(
            GroupCard::decode_wire(&bad_ver),
            Err(GroupWireV4Error::UnsupportedVersion(99))
        );

        let msg = sample_signed_public_message();
        let mut msg_v4 = msg.encode_v4().expect("encode");
        msg_v4.push(0x00);
        assert!(matches!(
            GroupPublicMessage::decode_wire(&msg_v4),
            Err(GroupWireV4Error::TrailingBytes(_))
        ));
    }

    #[test]
    fn v4_preserves_non_canonical_uppercase_hex_and_plain_strings_losslessly() {
        let mut card = sample_signed_card();
        card.group_id = "ABCDEF01".to_string();
        card.state_hash = "non-hex-fixture".to_string();
        let encoded = card.encode_v4().expect("encode");
        assert_eq!(GroupCard::decode_v4(&encoded).expect("decode"), card);
    }

    #[test]
    fn v4_rejects_trailing_bytes_for_both_raw_and_deflate_and_blocks_deflate_bombs() {
        let card = sample_signed_card();
        let wire = WireGroupCardV4::from_card(&card).expect("wire");
        let raw_payload = postcard::to_stdvec(&wire).expect("postcard");

        let mut raw_frame =
            Vec::with_capacity(GROUP_CARD_V4_PREFIX.len() + 2 + raw_payload.len() + 1);
        raw_frame.extend_from_slice(GROUP_CARD_V4_PREFIX);
        raw_frame.push(GROUP_WIRE_V4_VERSION);
        raw_frame.push(ENCODING_RAW);
        raw_frame.extend_from_slice(&raw_payload);
        assert_eq!(GroupCard::decode_v4(&raw_frame).expect("raw decode"), card);
        raw_frame.push(0xAA);
        assert_eq!(
            GroupCard::decode_v4(&raw_frame),
            Err(GroupWireV4Error::TrailingBytes(1))
        );

        let mut enc = DeflateEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(&raw_payload).expect("write");
        let deflated = enc.finish().expect("finish");
        let mut def_frame = Vec::with_capacity(GROUP_CARD_V4_PREFIX.len() + 2 + deflated.len() + 2);
        def_frame.extend_from_slice(GROUP_CARD_V4_PREFIX);
        def_frame.push(GROUP_WIRE_V4_VERSION);
        def_frame.push(ENCODING_DEFLATE);
        def_frame.extend_from_slice(&deflated);
        assert_eq!(
            GroupCard::decode_v4(&def_frame).expect("deflate decode"),
            card
        );
        def_frame.extend_from_slice(&[0xBE, 0xEF]);
        assert_eq!(
            GroupCard::decode_v4(&def_frame),
            Err(GroupWireV4Error::TrailingBytes(2))
        );

        let zeros = vec![0u8; MAX_GROUP_CARD_V4_DECOMPRESSED_BYTES + 1024];
        let mut bomb_enc = DeflateEncoder::new(Vec::new(), Compression::best());
        bomb_enc.write_all(&zeros).expect("write bomb");
        let bomb_body = bomb_enc.finish().expect("finish bomb");
        assert!(bomb_body.len() < 4096);
        let mut bomb_frame = Vec::new();
        bomb_frame.extend_from_slice(GROUP_CARD_V4_PREFIX);
        bomb_frame.push(GROUP_WIRE_V4_VERSION);
        bomb_frame.push(ENCODING_DEFLATE);
        bomb_frame.extend_from_slice(&bomb_body);
        assert_eq!(
            GroupCard::decode_v4(&bomb_frame),
            Err(GroupWireV4Error::DecompressedTooLarge)
        );

        let oversized = vec![0u8; MAX_GROUP_CARD_V4_WIRE_BYTES + 1];
        assert_eq!(
            GroupCard::decode_v4(&oversized),
            Err(GroupWireV4Error::WireTooLarge(
                MAX_GROUP_CARD_V4_WIRE_BYTES + 1
            ))
        );
    }

    #[test]
    fn v4_fails_closed_on_unknown_policy_and_message_kind_tags() {
        let card = sample_signed_card();
        let mut wire_card = WireGroupCardV4::from_card(&card).expect("wire");
        wire_card.policy_summary.discoverability = 99;
        let frame = encode_framed(
            GROUP_CARD_V4_PREFIX,
            &wire_card,
            MAX_GROUP_CARD_V4_WIRE_BYTES,
            MAX_GROUP_CARD_V4_DECOMPRESSED_BYTES,
        )
        .expect("encode bad discoverability");
        assert_eq!(
            GroupCard::decode_v4(&frame),
            Err(GroupWireV4Error::UnknownPolicyVariant)
        );

        let mut wire_card2 = WireGroupCardV4::from_card(&card).expect("wire");
        wire_card2.policy_summary.admission = WireAdmission::FutureTag(7);
        let frame2 = encode_framed(
            GROUP_CARD_V4_PREFIX,
            &wire_card2,
            MAX_GROUP_CARD_V4_WIRE_BYTES,
            MAX_GROUP_CARD_V4_DECOMPRESSED_BYTES,
        )
        .expect("encode future admission");
        assert_eq!(
            GroupCard::decode_v4(&frame2),
            Err(GroupWireV4Error::UnknownPolicyVariant)
        );

        let msg = sample_signed_public_message();
        let mut wire_msg = WireGroupPublicMessageV4::from_message(&msg);
        wire_msg.kind = 99;
        let msg_frame = encode_framed(
            GROUP_PUBLIC_MESSAGE_V4_PREFIX,
            &wire_msg,
            MAX_GROUP_PUBLIC_MSG_V4_WIRE_BYTES,
            MAX_GROUP_PUBLIC_MSG_V4_DECOMPRESSED_BYTES,
        )
        .expect("encode unknown kind");
        assert_eq!(
            GroupPublicMessage::decode_v4(&msg_frame),
            Err(GroupWireV4Error::UnsupportedMessageKind(99))
        );

        let mut huge_card = sample_signed_card();
        huge_card.description = "a".repeat(MAX_GROUP_CARD_V4_DECOMPRESSED_BYTES + 1024);
        assert_eq!(
            huge_card.encode_v4(),
            Err(GroupWireV4Error::DecompressedTooLarge)
        );
    }

    #[test]
    fn group_cert_fetch_response_v4_cuts_wire_size_over_75_percent_and_preserves_digest() {
        let user_kp = crate::identity::UserKeypair::generate().expect("user keypair");
        let agent_kp = AgentKeypair::generate().expect("agent keypair");
        let cert =
            crate::identity::AgentCertificate::issue(&user_kp, &agent_kp).expect("issue cert");
        let cert_bincode = bincode::serialize(&cert).expect("bincode cert");
        let digest = *blake3::hash(&cert_bincode).as_bytes();
        let group_id = hex::encode([0x55u8; 32]);

        let legacy_json = serde_json::to_vec(&serde_json::json!({
            "group_id": group_id,
            "cert_digest": hex::encode(digest),
            "cert_json_b64": BASE64_STANDARD.encode(serde_json::to_vec(&cert).expect("cert json")),
        }))
        .expect("legacy json");

        let v4 = GroupCertFetchResponseV4 {
            group_id: group_id.clone(),
            cert_digest: digest,
            cert_bincode: cert_bincode.clone(),
        };
        let encoded = v4.encode_v4().expect("encode v4 cert fetch");
        assert!(
            encoded.len() * 4 < legacy_json.len(),
            "expected X0XCF4 ({}) < 25% of legacy double-encoded JSON ({})",
            encoded.len(),
            legacy_json.len()
        );

        let decoded = GroupCertFetchResponseV4::decode_v4(&encoded).expect("decode v4");
        assert_eq!(decoded, v4);
        assert_eq!(*blake3::hash(&decoded.cert_bincode).as_bytes(), digest);

        let mut trailing = encoded.clone();
        trailing.push(0x01);
        assert!(matches!(
            GroupCertFetchResponseV4::decode_v4(&trailing),
            Err(GroupWireV4Error::TrailingBytes(_))
        ));
    }

    #[test]
    fn machine_announcement_v4_single_sig_cuts_size_verifies_and_matches_v3_storm_digest() {
        let machine_kp = crate::identity::MachineKeypair::generate().expect("machine kp");
        let kem_pk = vec![0x42u8; crate::groups::kem_envelope::KEM_VARIANT.public_key_size()];
        let addr: std::net::SocketAddr = "203.0.113.42:5483".parse().expect("addr");
        let placement = vec![(crate::identity::AgentId([0x77u8; 32]), [0x88u8; 32])];

        let mut v4 = crate::MachineAnnouncementV4 {
            machine_id: machine_kp.machine_id(),
            machine_public_key: Vec::new(),
            addresses: vec![addr],
            announced_at: 1_700_000_123,
            nat_type: Some("FullCone".to_string()),
            can_receive_direct: Some(true),
            is_relay: Some(false),
            is_coordinator: Some(false),
            reachable_via: Vec::new(),
            relay_candidates: Vec::new(),
            machine_kem_public_key: kem_pk.clone(),
            placement_digests: placement.clone(),
            move_protocol: 1,
            machine_signature: Vec::new(),
        };
        v4.sign(&machine_kp).expect("sign v4");
        v4.verify().expect("verify v4");

        let v4_wire = v4.encode_v4().expect("encode v4");
        let decoded = crate::MachineAnnouncementV4::decode_v4(&v4_wire).expect("decode v4");
        assert_eq!(decoded, v4);
        decoded.verify().expect("decoded v4 verifies");

        // Compare against double-signed V3 bincode size: V4 eliminates the 3,309 B base sig.
        let v3 = crate::MachineAnnouncementV3 {
            base: crate::MachineAnnouncement {
                machine_id: v4.machine_id,
                machine_public_key: v4.machine_public_key.clone(),
                addresses: v4.addresses.clone(),
                announced_at: v4.announced_at,
                machine_signature: vec![0xAAu8; 3_309],
                nat_type: v4.nat_type.clone(),
                can_receive_direct: v4.can_receive_direct,
                is_relay: v4.is_relay,
                is_coordinator: v4.is_coordinator,
                reachable_via: v4.reachable_via.clone(),
                relay_candidates: v4.relay_candidates.clone(),
            },
            machine_kem_public_key: kem_pk,
            placement_digests: placement,
            move_protocol: 1,
            machine_signature_v3: v4.machine_signature.clone(),
        };
        let v3_wire = bincode::serialize(&v3).expect("bincode v3");
        assert!(
            v4_wire.len() + 3_000 < v3_wire.len(),
            "expected X0XMA4 ({}) to save >3,000 B vs V3 ({})",
            v4_wire.len(),
            v3_wire.len()
        );

        // Tampered field and bad KEM key length must fail verification.
        let mut tampered = decoded.clone();
        tampered.announced_at += 1;
        assert!(tampered.verify().is_err());

        let mut bad_kem = decoded.clone();
        bad_kem.machine_kem_public_key = vec![0x01; 17];
        assert!(bad_kem.verify().is_err());

        let mut trailing = v4_wire;
        trailing.push(0x99);
        assert!(matches!(
            crate::MachineAnnouncementV4::decode_v4(&trailing),
            Err(GroupWireV4Error::TrailingBytes(_))
        ));
    }

    #[test]
    fn group_card_v4_requires_json_encoding_when_creation_nonce_present() {
        let mut card = sample_signed_card();
        card.creation_nonce = Some("ab".repeat(32));
        assert_eq!(
            WireGroupCardV4::from_card(&card),
            Err(GroupWireV4Error::RequiresJsonEncoding)
        );
        assert_eq!(
            card.encode_v4(),
            Err(GroupWireV4Error::RequiresJsonEncoding)
        );
    }
}
