//! Compact binary wire format (v3) and dual-format link codec for `AgentCard`.

use base64::Engine as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// URI prefix for shareable agent card links.
pub const AGENT_CARD_LINK_PREFIX: &str = "x0x://agent/";

/// Leading version byte identifying a postcard-encoded v3 `AgentCard` payload.
///
/// Legacy JSON payloads always begin with `b'{'` (`0x7B`), so decoders dispatch
/// unambiguously on the first decoded byte.
pub const AGENT_CARD_WIRE_V3: u8 = 0x03;

/// Maximum decoded byte length accepted for an agent card payload.
///
/// Sized above multi-group `--include-groups` cards (each embedded invite link
/// may reach 40 KiB) while bounding untrusted allocations.
pub const MAX_AGENT_CARD_DECODED_BYTES: usize = 512 * 1024;

/// Maximum base64url character length corresponding to [`MAX_AGENT_CARD_DECODED_BYTES`].
pub const MAX_AGENT_CARD_B64_BYTES: usize = (MAX_AGENT_CARD_DECODED_BYTES * 4).div_ceil(3);

/// Maximum raw input string length accepted before stripping whitespace.
pub const MAX_AGENT_CARD_RAW_LINK_BYTES: usize = 1024 * 1024;

/// Dedicated positional `postcard` wire representation of an `AgentCard` (v3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentCardWireV3 {
    pub display_name: String,
    pub agent_id: [u8; 32],
    pub machine_id: [u8; 32],
    pub user_id: Option<[u8; 32]>,
    pub addresses: Vec<String>,
    pub groups: Vec<CardGroupWireV3>,
    pub stores: Vec<CardStoreWireV3>,
    pub created_at: u64,
    pub dm_capabilities: Option<DmCapabilitiesWireV3>,
    #[serde(with = "opt_raw_bytes")]
    pub agent_public_key: Option<Vec<u8>>,
    #[serde(with = "opt_raw_bytes")]
    pub signature: Option<Vec<u8>>,
    pub owner_name: Option<String>,
    pub signature_scheme: Option<String>,
}

/// Group entry inside [`AgentCardWireV3`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardGroupWireV3 {
    pub name: String,
    pub invite_link: String,
}

/// KV store entry inside [`AgentCardWireV3`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardStoreWireV3 {
    pub name: String,
    pub topic: String,
}

/// Direct-messaging capability advertisement inside [`AgentCardWireV3`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmCapabilitiesWireV3 {
    pub max_protocol_version: u16,
    pub gossip_inbox: bool,
    pub kem_algorithm: String,
    pub max_envelope_bytes: u64,
    #[serde(with = "raw_bytes")]
    pub kem_public_key: Vec<u8>,
    pub digest_support: bool,
}

/// Decoded payload from an `x0x://agent/...` link before domain conversion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodedCardPayload {
    /// Legacy JSON card bytes (leading `b'{'`).
    Json(Vec<u8>),
    /// Postcard v3 wire struct (leading [`AGENT_CARD_WIRE_V3`]).
    V3(Box<AgentCardWireV3>),
}

/// Decode a 64-character lowercase hex string into 32 raw bytes.
///
/// Rejects uppercase hex so round-tripping back through `hex::encode` is
/// character-for-character lossless.
pub fn decode_lower_hex_32(field: &str, s: &str) -> Result<[u8; 32], String> {
    if s.len() != 64 || !is_lowercase_hex(s) {
        return Err(format!(
            "{field} must be 64 lowercase hex characters for lossless v3 encoding"
        ));
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(s, &mut out).map_err(|e| format!("invalid {field} hex: {e}"))?;
    Ok(out)
}

/// Decode an even-length lowercase hex string into raw bytes.
///
/// Rejects uppercase hex so round-tripping back through `hex::encode` is
/// character-for-character lossless.
pub fn decode_lower_hex_vec(field: &str, s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) || !is_lowercase_hex(s) {
        return Err(format!(
            "{field} must be even-length lowercase hex for lossless v3 encoding"
        ));
    }
    hex::decode(s).map_err(|e| format!("invalid {field} hex: {e}"))
}

fn is_lowercase_hex(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

/// Encode [`AgentCardWireV3`] with its leading [`AGENT_CARD_WIRE_V3`] version byte.
pub fn encode_v3_bytes(wire: &AgentCardWireV3) -> Result<Vec<u8>, String> {
    let body =
        postcard::to_stdvec(wire).map_err(|e| format!("failed to encode v3 card postcard: {e}"))?;
    let total = 1usize.saturating_add(body.len());
    if total > MAX_AGENT_CARD_DECODED_BYTES {
        return Err(format!(
            "encoded v3 card exceeds maximum size ({total} > {MAX_AGENT_CARD_DECODED_BYTES})"
        ));
    }
    let mut out = Vec::with_capacity(total);
    out.push(AGENT_CARD_WIRE_V3);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Decode a version-prefixed v3 binary card payload with exact body consumption.
pub fn decode_v3_bytes(bytes: &[u8]) -> Result<AgentCardWireV3, String> {
    let Some((&version, body)) = bytes.split_first() else {
        return Err("empty agent card payload".to_string());
    };
    if bytes.len() > MAX_AGENT_CARD_DECODED_BYTES {
        return Err(format!(
            "agent card payload exceeds maximum size ({} > {MAX_AGENT_CARD_DECODED_BYTES})",
            bytes.len()
        ));
    }
    if version != AGENT_CARD_WIRE_V3 {
        return Err(format!(
            "unsupported agent card version byte: 0x{version:02x}"
        ));
    }
    let (wire, rest) = postcard::take_from_bytes::<AgentCardWireV3>(body)
        .map_err(|e| format!("invalid v3 card postcard: {e}"))?;
    if !rest.is_empty() {
        return Err(format!(
            "invalid v3 card: {} unexpected trailing byte(s)",
            rest.len()
        ));
    }
    Ok(wire)
}

/// Encode [`AgentCardWireV3`] as an `x0x://agent/<base64url-no-pad>` link.
pub fn encode_v3_link(wire: &AgentCardWireV3) -> Result<String, String> {
    let bytes = encode_v3_bytes(wire)?;
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&bytes);
    Ok(format!("{AGENT_CARD_LINK_PREFIX}{b64}"))
}

/// Dual-decode an `x0x://agent/<base64url>` link (or raw base64url) into its
/// versioned payload representation.
pub fn decode_card_link_payload(link: &str) -> Result<DecodedCardPayload, String> {
    if link.len() > MAX_AGENT_CARD_RAW_LINK_BYTES {
        return Err(format!(
            "card link exceeds maximum length ({} > {MAX_AGENT_CARD_RAW_LINK_BYTES})",
            link.len()
        ));
    }
    let compact: String = link.chars().filter(|c| !c.is_whitespace()).collect();
    let b64 = compact
        .strip_prefix(AGENT_CARD_LINK_PREFIX)
        .unwrap_or(&compact);
    if b64.is_empty() {
        return Err("empty card link".to_string());
    }
    if b64.len() > MAX_AGENT_CARD_B64_BYTES {
        return Err(format!(
            "card link payload exceeds maximum length ({} > {MAX_AGENT_CARD_B64_BYTES})",
            b64.len()
        ));
    }
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(b64)
        .map_err(|e| format!("invalid base64: {e}"))?;
    if bytes.len() > MAX_AGENT_CARD_DECODED_BYTES {
        return Err(format!(
            "agent card payload exceeds maximum size ({} > {MAX_AGENT_CARD_DECODED_BYTES})",
            bytes.len()
        ));
    }
    let Some(&first) = bytes.first() else {
        return Err("empty agent card payload".to_string());
    };
    match first {
        b'{' => Ok(DecodedCardPayload::Json(bytes)),
        AGENT_CARD_WIRE_V3 => decode_v3_bytes(&bytes).map(|w| DecodedCardPayload::V3(Box::new(w))),
        other => Err(format!(
            "unsupported agent card version byte: 0x{other:02x}"
        )),
    }
}

/// Convert [`AgentCardWireV3`] to the canonical `AgentCard` JSON value shape.
#[must_use]
pub fn wire_v3_to_json_value(wire: &AgentCardWireV3) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    map.insert(
        "display_name".to_string(),
        serde_json::Value::String(wire.display_name.clone()),
    );
    map.insert(
        "agent_id".to_string(),
        serde_json::Value::String(hex::encode(wire.agent_id)),
    );
    map.insert(
        "machine_id".to_string(),
        serde_json::Value::String(hex::encode(wire.machine_id)),
    );
    if let Some(uid) = &wire.user_id {
        map.insert(
            "user_id".to_string(),
            serde_json::Value::String(hex::encode(uid)),
        );
    }
    map.insert(
        "addresses".to_string(),
        serde_json::Value::Array(
            wire.addresses
                .iter()
                .cloned()
                .map(serde_json::Value::String)
                .collect(),
        ),
    );
    if !wire.groups.is_empty() {
        map.insert(
            "groups".to_string(),
            serde_json::Value::Array(
                wire.groups
                    .iter()
                    .map(|g| {
                        serde_json::json!({
                            "name": g.name,
                            "invite_link": g.invite_link,
                        })
                    })
                    .collect(),
            ),
        );
    }
    if !wire.stores.is_empty() {
        map.insert(
            "stores".to_string(),
            serde_json::Value::Array(
                wire.stores
                    .iter()
                    .map(|s| {
                        serde_json::json!({
                            "name": s.name,
                            "topic": s.topic,
                        })
                    })
                    .collect(),
            ),
        );
    }
    map.insert(
        "created_at".to_string(),
        serde_json::Value::Number(serde_json::Number::from(wire.created_at)),
    );
    if let Some(caps) = &wire.dm_capabilities {
        let mut caps_map = serde_json::Map::new();
        caps_map.insert(
            "max_protocol_version".to_string(),
            serde_json::Value::Number(serde_json::Number::from(caps.max_protocol_version)),
        );
        caps_map.insert(
            "gossip_inbox".to_string(),
            serde_json::Value::Bool(caps.gossip_inbox),
        );
        caps_map.insert(
            "kem_algorithm".to_string(),
            serde_json::Value::String(caps.kem_algorithm.clone()),
        );
        caps_map.insert(
            "max_envelope_bytes".to_string(),
            serde_json::Value::Number(serde_json::Number::from(caps.max_envelope_bytes)),
        );
        caps_map.insert(
            "kem_public_key".to_string(),
            serde_json::Value::Array(
                caps.kem_public_key
                    .iter()
                    .copied()
                    .map(|b| serde_json::Value::Number(serde_json::Number::from(b)))
                    .collect(),
            ),
        );
        if caps.digest_support {
            caps_map.insert("digest_support".to_string(), serde_json::Value::Bool(true));
        }
        map.insert(
            "dm_capabilities".to_string(),
            serde_json::Value::Object(caps_map),
        );
    }
    if let Some(pk) = &wire.agent_public_key {
        map.insert(
            "agent_public_key".to_string(),
            serde_json::Value::String(hex::encode(pk)),
        );
    }
    if let Some(sig) = &wire.signature {
        map.insert(
            "signature".to_string(),
            serde_json::Value::String(hex::encode(sig)),
        );
    }
    if let Some(owner) = &wire.owner_name {
        map.insert(
            "owner_name".to_string(),
            serde_json::Value::String(owner.clone()),
        );
    }
    if let Some(scheme) = &wire.signature_scheme {
        map.insert(
            "signature_scheme".to_string(),
            serde_json::Value::String(scheme.clone()),
        );
    }
    serde_json::Value::Object(map)
}

/// Dual-decode an `x0x://agent/...` card link (legacy JSON or binary v3) into a
/// JSON object value suitable for CLI display and reveal-note inspection.
#[must_use]
pub fn decode_card_link_json(link: &str) -> Option<serde_json::Value> {
    match decode_card_link_payload(link).ok()? {
        DecodedCardPayload::Json(json_bytes) => {
            let val: serde_json::Value = serde_json::from_slice(&json_bytes).ok()?;
            let obj = val.as_object()?;
            let has_required = obj.get("display_name").and_then(|v| v.as_str()).is_some()
                && obj.get("agent_id").and_then(|v| v.as_str()).is_some()
                && obj.get("machine_id").and_then(|v| v.as_str()).is_some()
                && obj.get("created_at").and_then(|v| v.as_u64()).is_some();
            has_required.then_some(val)
        }
        DecodedCardPayload::V3(wire) => {
            usize::try_from(
                wire.dm_capabilities
                    .as_ref()
                    .map_or(0, |c| c.max_envelope_bytes),
            )
            .ok()?;
            Some(wire_v3_to_json_value(&wire))
        }
    }
}

/// Serialize/deserialize `Vec<u8>` as a postcard byte slice so the decoder
/// checks slice bounds against the remaining input buffer before allocating.
mod raw_bytes {
    use super::*;

    pub(super) fn serialize<S>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_bytes(bytes)
    }

    pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct BytesVisitor;

        impl serde::de::Visitor<'_> for BytesVisitor {
            type Value = Vec<u8>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a byte slice")
            }

            fn visit_bytes<E>(self, v: &[u8]) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(v.to_vec())
            }

            fn visit_byte_buf<E>(self, v: Vec<u8>) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(v)
            }
        }

        deserializer.deserialize_bytes(BytesVisitor)
    }
}

mod opt_raw_bytes {
    use super::*;

    #[derive(Serialize)]
    #[serde(transparent)]
    struct RawRef<'a>(#[serde(with = "super::raw_bytes")] &'a [u8]);

    #[derive(Deserialize)]
    #[serde(transparent)]
    struct RawBuf(#[serde(with = "super::raw_bytes")] Vec<u8>);

    pub(super) fn serialize<S>(value: &Option<Vec<u8>>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        value.as_deref().map(RawRef).serialize(serializer)
    }

    pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<Option<Vec<u8>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        Option::<RawBuf>::deserialize(deserializer).map(|opt| opt.map(|b| b.0))
    }
}
