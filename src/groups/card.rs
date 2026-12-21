//! Shareable identity cards for x0x agents.
//!
//! An `AgentCard` is a portable, shareable representation of an agent's
//! identity. It can be encoded as a `x0x://agent/<base64url>` link and
//! shared via email, chat, QR code, or any out-of-band channel.
//!
//! When imported, the card adds the agent to the local contact store
//! so they can be discovered, trusted, and communicated with.

use crate::error::IdentityError;
use crate::identity::{AgentId, AgentKeypair};
use ant_quic::crypto::raw_public_keys::pqc::{
    sign_with_ml_dsa, verify_with_ml_dsa, MlDsaSignature,
};
use ant_quic::MlDsaPublicKey;
use serde::{Deserialize, Serialize};
pub use x0x_identity::card_wire::{
    decode_card_link_json, AgentCardWireV3, CardGroupWireV3, CardStoreWireV3, DmCapabilitiesWireV3,
    AGENT_CARD_LINK_PREFIX, AGENT_CARD_WIRE_V3, MAX_AGENT_CARD_DECODED_BYTES,
};
use x0x_identity::card_wire::{
    decode_card_link_payload, decode_lower_hex_32, decode_lower_hex_vec, decode_v3_bytes,
    encode_v3_bytes, encode_v3_link, DecodedCardPayload,
};

/// FROZEN: v1 bytes are exactly the pre-0036 encoding — see
/// [`AgentCard::signable_bytes`].
const AGENT_CARD_SIGNATURE_DOMAIN: &[u8] = b"x0x-agent-card-v1";

/// A distinct domain: a v2 signature never verifies under the v1 rule.
const AGENT_CARD_SIGNATURE_DOMAIN_V2: &[u8] = b"x0x-agent-card-v2";

/// Stable scheme identifier recorded on v2-signed cards (mirrors the
/// `x0x.agent-sign.v2.ml-dsa-65` convention from `/agent/sign`).
pub const AGENT_CARD_SIGNATURE_SCHEME_V2: &str = "x0x.agent-card.v2.ml-dsa-65";

/// A shareable identity card for an x0x agent.
///
/// Pre-ADR-0036 peers verify v1 only and reject owner-named (v2) cards;
/// this is the ADR-0029 fail-closed posture for unknown versions.
/// Ownerless cards interoperate both ways.
///
/// Contains everything someone needs to find and trust you on the network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentCard {
    /// Human-readable display name (e.g., "David", "alice-bot").
    pub display_name: String,

    /// Agent ID (hex-encoded, 64 chars).
    pub agent_id: String,

    /// Machine ID (hex-encoded, 64 chars). The ant-quic raw public key hash.
    pub machine_id: String,

    /// User ID (hex-encoded, 64 chars). Only present if the agent has a
    /// human identity and chose to include it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,

    /// Network addresses where this agent can be reached (IP:port).
    /// May be empty if the agent hasn't announced yet.
    #[serde(default)]
    pub addresses: Vec<String>,

    /// Groups this agent belongs to, with invite links.
    /// Allows one-click "add me AND join my groups".
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<CardGroup>,

    /// KvStore topics this agent wants to share.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stores: Vec<CardStore>,

    /// Unix seconds when this card was generated.
    pub created_at: u64,

    /// Direct-messaging transport capabilities advertised by this agent.
    /// Added in x0x 0.18 (C — DM over gossip). Cards predating 0.18 carry
    /// `None`, interpreted by senders as "raw-QUIC / legacy only".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dm_capabilities: Option<crate::dm::DmCapabilities>,

    /// Hex ML-DSA-65 public key of the signing agent. Present on signed
    /// cards (x0x ≥ 0.24, ADR-0017) so verifiers can check `signature` and
    /// bind it to `agent_id` (which is SHA-256 of this key).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_public_key: Option<String>,

    /// Hex ML-DSA-65 signature over [`AgentCard::signable_bytes`]. Present on
    /// signed cards; legacy unsigned cards carry `None` and still parse.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,

    /// Human-readable name of the owner behind this agent (ADR-0036),
    /// e.g. "David Irvine". Populated from the daemon's stored self-profile
    /// (`human_name`); absent on cards from installs without one. A card
    /// carrying an owner_name is signed under the v2 domain
    /// (`AGENT_CARD_SIGNATURE_DOMAIN_V2`) and records
    /// [`AGENT_CARD_SIGNATURE_SCHEME_V2`] in `signature_scheme`; cards
    /// without one keep the exact v1 encoding, so pre-0036 verifiers only
    /// ever see byte-compatible v1 cards.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_name: Option<String>,

    /// Signing scheme marker. `None` (or absent) = v1 (pre-0036) signature;
    /// `Some(AGENT_CARD_SIGNATURE_SCHEME_V2)` = v2. The marker is itself a
    /// v2-signed field, so stripping it from a v2 card invalidates the
    /// signature (fail-closed), and a v1 card cannot gain one without a new
    /// signature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_scheme: Option<String>,
}

/// A group reference inside an agent card.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardGroup {
    /// Group name.
    pub name: String,
    /// Invite link (`x0x://invite/...`).
    pub invite_link: String,
}

/// A store reference inside an agent card.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardStore {
    /// Store name.
    pub name: String,
    /// Gossip topic for the store.
    pub topic: String,
}

impl AgentCard {
    /// Create a new agent card.
    #[must_use]
    pub fn new(display_name: String, agent_id: &AgentId, machine_id: &str) -> Self {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        Self {
            display_name,
            agent_id: hex::encode(agent_id.as_bytes()),
            machine_id: machine_id.to_string(),
            user_id: None,
            owner_name: None,
            signature_scheme: None,
            addresses: Vec::new(),
            groups: Vec::new(),
            stores: Vec::new(),
            created_at: now,
            dm_capabilities: Some(crate::dm::DmCapabilities::pending()),
            agent_public_key: None,
            signature: None,
        }
    }

    /// Encode this card as a shareable JSON link (default format in v0.66).
    ///
    /// Format: `x0x://agent/<base64url(json)>`
    #[must_use]
    pub fn to_link(&self) -> String {
        let json = serde_json::to_string(self).unwrap_or_default();
        use base64::Engine;
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json.as_bytes());
        format!("{AGENT_CARD_LINK_PREFIX}{b64}")
    }

    /// Encode this card into compact version-prefixed postcard v3 bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if an ID or hex key field is not lossless lowercase hex
    /// or if the encoded payload exceeds [`MAX_AGENT_CARD_DECODED_BYTES`].
    pub fn to_v3_bytes(&self) -> std::result::Result<Vec<u8>, String> {
        let wire = AgentCardWireV3::try_from(self)?;
        encode_v3_bytes(&wire)
    }

    /// Decode an `AgentCard` from compact version-prefixed postcard v3 bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if the version byte is not [`AGENT_CARD_WIRE_V3`], the
    /// payload is oversized or malformed, or trailing bytes remain.
    pub fn from_v3_bytes(bytes: &[u8]) -> std::result::Result<Self, String> {
        let wire = decode_v3_bytes(bytes)?;
        Self::try_from(wire)
    }

    /// Encode this card as a compact binary v3 shareable link.
    ///
    /// Format: `x0x://agent/<base64url(0x03 || postcard)>`
    ///
    /// # Errors
    ///
    /// Returns an error if lossless v3 encoding fails.
    pub fn to_link_v3(&self) -> std::result::Result<String, String> {
        let wire = AgentCardWireV3::try_from(self)?;
        encode_v3_link(&wire)
    }

    /// Parse a card from a link string (dual-decodes legacy JSON and postcard v3).
    ///
    /// Accepts `x0x://agent/<base64>` or raw base64, ignoring surrounding or
    /// line-wrap whitespace.
    ///
    /// # Errors
    ///
    /// Returns an error if the link is oversized, has an unknown version byte,
    /// or fails JSON/postcard decoding.
    pub fn from_link(link: &str) -> std::result::Result<Self, String> {
        match decode_card_link_payload(link)? {
            DecodedCardPayload::Json(json_bytes) => {
                let json_str =
                    String::from_utf8(json_bytes).map_err(|e| format!("invalid UTF-8: {e}"))?;
                serde_json::from_str(&json_str).map_err(|e| format!("invalid card JSON: {e}"))
            }
            DecodedCardPayload::V3(wire) => Self::try_from(*wire),
        }
    }

    /// Get a short display string for this card.
    #[must_use]
    pub fn short_display(&self) -> String {
        let id_short = if self.agent_id.len() >= 8 {
            &self.agent_id[..8]
        } else {
            &self.agent_id
        };
        format!("{} ({}…)", self.display_name, id_short)
    }

    /// Canonical v1 bytes signed by the agent to produce
    /// [`AgentCard::signature`] (ADR-0017, pre-0036).
    ///
    /// Deterministic, domain-prefixed, length-prefixed encoding of every
    /// semantic field plus `agent_public_key`. Excludes `signature` itself.
    ///
    /// FROZEN (review P0): `owner_name` and `signature_scheme` are NOT
    /// encoded here, even as empty strings — `push_len_prefixed("")`
    /// appends four zero bytes and would break every pre-0036 signature in
    /// both directions. v1 bytes must remain byte-identical to the
    /// pre-0036 encoder; `signable_bytes_v1_matches_frozen_pre0036_vector`
    /// pins them against a hardcoded vector.
    ///
    /// FROZEN (#450): `dm_capabilities` is bincode-encoded in its
    /// pre-#437 five-field projection (see the encoding site below) so a
    /// card signed with `digest_support: true` still verifies on a
    /// v0.40.4 reader that drops the field. Post-v1 caps fields must
    /// never enter this encoding.
    #[must_use]
    pub fn signable_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(512);
        buf.extend_from_slice(AGENT_CARD_SIGNATURE_DOMAIN);
        push_len_prefixed(&mut buf, self.display_name.as_bytes());
        push_len_prefixed(&mut buf, self.agent_id.as_bytes());
        push_len_prefixed(&mut buf, self.machine_id.as_bytes());
        push_len_prefixed(&mut buf, self.user_id.as_deref().unwrap_or("").as_bytes());
        buf.extend_from_slice(&(self.addresses.len() as u32).to_le_bytes());
        for a in &self.addresses {
            push_len_prefixed(&mut buf, a.as_bytes());
        }
        buf.extend_from_slice(&(self.groups.len() as u32).to_le_bytes());
        for g in &self.groups {
            push_len_prefixed(&mut buf, g.name.as_bytes());
            push_len_prefixed(&mut buf, g.invite_link.as_bytes());
        }
        buf.extend_from_slice(&(self.stores.len() as u32).to_le_bytes());
        for s in &self.stores {
            push_len_prefixed(&mut buf, s.name.as_bytes());
            push_len_prefixed(&mut buf, s.topic.as_bytes());
        }
        buf.extend_from_slice(&(self.created_at).to_le_bytes());
        // The caps encoding is frozen to the five-field shape that v0.40.4
        // readers rebuild, so `digest_support` is unsigned in cards.
        let dm_bytes = bincode::serialize(
            &self
                .dm_capabilities
                .as_ref()
                .map(crate::dm::DmCapabilities::to_v1_wire),
        )
        .unwrap_or_default();
        push_len_prefixed(&mut buf, &dm_bytes);
        push_len_prefixed(
            &mut buf,
            self.agent_public_key.as_deref().unwrap_or("").as_bytes(),
        );
        buf
    }

    /// Canonical v2 bytes (ADR-0036): the v1 field set, under the v2
    /// domain, plus `owner_name` and the scheme identifier — both
    /// committed, so neither can be stripped or swapped without breaking
    /// the signature.
    #[must_use]
    pub fn signable_bytes_v2(&self) -> Vec<u8> {
        let mut buf = self.signable_bytes();
        let v1_len = AGENT_CARD_SIGNATURE_DOMAIN.len();
        let v2_len = AGENT_CARD_SIGNATURE_DOMAIN_V2.len();
        buf.splice(0..v1_len, AGENT_CARD_SIGNATURE_DOMAIN_V2.iter().copied());
        buf.reserve(v2_len - v1_len + 4 + self.owner_name.as_deref().map_or(0, str::len));
        push_len_prefixed(
            &mut buf,
            self.owner_name.as_deref().unwrap_or("").as_bytes(),
        );
        push_len_prefixed(&mut buf, AGENT_CARD_SIGNATURE_SCHEME_V2.as_bytes());
        buf
    }

    /// Sign this card with the agent keypair (ADR-0017).
    ///
    /// Populates `agent_public_key` and `signature`. The signature commits to
    /// the agent public key, binding it to `agent_id` (SHA-256 of that key) so
    /// a recipient cannot swap in a foreign key.
    ///
    /// ADR-0036 domain selection: a card with an `owner_name` signs the v2
    /// encoding and records [`AGENT_CARD_SIGNATURE_SCHEME_V2`]; a card
    /// without one signs the v1 encoding exactly as pre-0036 did. The
    /// scheme marker is itself signed, so it cannot be stripped.
    ///
    /// # Errors
    /// Returns an error if ML-DSA-65 signing fails.
    pub fn sign(&mut self, keypair: &AgentKeypair) -> Result<(), IdentityError> {
        self.agent_public_key = Some(hex::encode(keypair.public_key().as_bytes()));
        self.signature = None;
        // The v2 encoding commits the scheme constant, not this field.
        if self.owner_name.is_some() {
            self.signature_scheme = Some(AGENT_CARD_SIGNATURE_SCHEME_V2.to_string());
        } else {
            self.signature_scheme = None;
        }
        let bytes = if self.owner_name.is_some() {
            self.signable_bytes_v2()
        } else {
            self.signable_bytes()
        };
        let sig = sign_with_ml_dsa(keypair.secret_key(), &bytes).map_err(|e| {
            IdentityError::CertificateVerification(format!("agent card sign: {e:?}"))
        })?;
        self.signature = Some(hex::encode(sig.as_bytes()));
        Ok(())
    }

    /// Verify the agent signature on this card.
    ///
    /// Checks the embedded `agent_public_key` hashes to `agent_id` and that
    /// `signature` verifies under the card's recorded signing scheme.
    ///
    /// ADR-0036 scheme dispatch:
    /// - `signature_scheme: None` → v1 verification over
    ///   [`AgentCard::signable_bytes`] (byte-identical to pre-0036). A v1
    ///   card that carries an `owner_name` is REJECTED: v1 bytes do not
    ///   cover that field, so the name would ride unsigned (fail closed).
    /// - `signature_scheme: Some(AGENT_CARD_SIGNATURE_SCHEME_V2)` → v2
    ///   verification over [`AgentCard::signable_bytes_v2`], which commits
    ///   the owner name and the scheme marker.
    /// - any other scheme → explicit unknown-scheme error (never a silent
    ///   fallback).
    ///
    /// # Errors
    /// Returns an error if the card is unsigned, the key/id binding fails,
    /// the scheme is unknown, an unsigned field is present on a v1 card, or
    /// the signature is invalid.
    pub fn verify_signature(&self) -> Result<(), IdentityError> {
        let (Some(sig_hex), Some(pk_hex)) =
            (self.signature.as_ref(), self.agent_public_key.as_ref())
        else {
            return Err(IdentityError::CertificateVerification(
                "agent card is not signed".to_string(),
            ));
        };
        let pubkey_bytes = hex::decode(pk_hex)
            .map_err(|e| IdentityError::CertificateVerification(format!("bad pubkey hex: {e}")))?;
        let pubkey = MlDsaPublicKey::from_bytes(&pubkey_bytes)
            .map_err(|e| IdentityError::CertificateVerification(format!("bad pubkey: {e:?}")))?;
        let derived = hex::encode(ant_quic::derive_peer_id_from_public_key(&pubkey).0);
        if derived != self.agent_id {
            return Err(IdentityError::CertificateVerification(format!(
                "agent_id {} does not match key-derived id {derived}",
                self.agent_id
            )));
        }
        let sig_bytes = hex::decode(sig_hex)
            .map_err(|e| IdentityError::CertificateVerification(format!("bad sig hex: {e}")))?;
        let sig = MlDsaSignature::from_bytes(&sig_bytes)
            .map_err(|e| IdentityError::CertificateVerification(format!("bad sig: {e:?}")))?;
        let bytes = match self.signature_scheme.as_deref() {
            None => {
                if self.owner_name.is_some() {
                    return Err(IdentityError::CertificateVerification(
                        "v1-signed card carries an unsigned owner_name; rejecting (ADR-0036)"
                            .to_string(),
                    ));
                }
                self.signable_bytes()
            }
            Some(AGENT_CARD_SIGNATURE_SCHEME_V2) => self.signable_bytes_v2(),
            Some(other) => {
                return Err(IdentityError::CertificateVerification(format!(
                    "unknown agent card signature scheme: {other}"
                )));
            }
        };
        verify_with_ml_dsa(&pubkey, &bytes, &sig).map_err(|e| {
            IdentityError::CertificateVerification(format!("agent card verify: {e:?}"))
        })?;
        Ok(())
    }
}

fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    buf.extend_from_slice(bytes);
}

impl TryFrom<&AgentCard> for AgentCardWireV3 {
    type Error = String;

    fn try_from(card: &AgentCard) -> std::result::Result<Self, Self::Error> {
        let agent_id = decode_lower_hex_32("agent_id", &card.agent_id)?;
        let machine_id = decode_lower_hex_32("machine_id", &card.machine_id)?;
        let user_id = card
            .user_id
            .as_deref()
            .map(|uid| decode_lower_hex_32("user_id", uid))
            .transpose()?;
        let agent_public_key = card
            .agent_public_key
            .as_deref()
            .map(|pk| decode_lower_hex_vec("agent_public_key", pk))
            .transpose()?;
        let signature = card
            .signature
            .as_deref()
            .map(|sig| decode_lower_hex_vec("signature", sig))
            .transpose()?;
        let dm_capabilities = card
            .dm_capabilities
            .as_ref()
            .map(|caps| {
                let max_envelope_bytes = u64::try_from(caps.max_envelope_bytes)
                    .map_err(|e| format!("invalid max_envelope_bytes: {e}"))?;
                Ok::<DmCapabilitiesWireV3, String>(DmCapabilitiesWireV3 {
                    max_protocol_version: caps.max_protocol_version,
                    gossip_inbox: caps.gossip_inbox,
                    kem_algorithm: caps.kem_algorithm.clone(),
                    max_envelope_bytes,
                    kem_public_key: caps.kem_public_key.clone(),
                    digest_support: caps.digest_support,
                })
            })
            .transpose()?;
        Ok(Self {
            display_name: card.display_name.clone(),
            agent_id,
            machine_id,
            user_id,
            addresses: card.addresses.clone(),
            groups: card
                .groups
                .iter()
                .map(|g| CardGroupWireV3 {
                    name: g.name.clone(),
                    invite_link: g.invite_link.clone(),
                })
                .collect(),
            stores: card
                .stores
                .iter()
                .map(|s| CardStoreWireV3 {
                    name: s.name.clone(),
                    topic: s.topic.clone(),
                })
                .collect(),
            created_at: card.created_at,
            dm_capabilities,
            agent_public_key,
            signature,
            owner_name: card.owner_name.clone(),
            signature_scheme: card.signature_scheme.clone(),
        })
    }
}

impl TryFrom<AgentCardWireV3> for AgentCard {
    type Error = String;

    fn try_from(wire: AgentCardWireV3) -> std::result::Result<Self, Self::Error> {
        let dm_capabilities = wire
            .dm_capabilities
            .map(|caps| {
                let max_envelope_bytes = usize::try_from(caps.max_envelope_bytes)
                    .map_err(|e| format!("max_envelope_bytes overflows usize: {e}"))?;
                Ok::<crate::dm::DmCapabilities, String>(crate::dm::DmCapabilities {
                    max_protocol_version: caps.max_protocol_version,
                    gossip_inbox: caps.gossip_inbox,
                    kem_algorithm: caps.kem_algorithm,
                    max_envelope_bytes,
                    kem_public_key: caps.kem_public_key,
                    digest_support: caps.digest_support,
                    application_registry: crate::dm::CapabilityRegistry::default(),
                })
            })
            .transpose()?;
        Ok(Self {
            display_name: wire.display_name,
            agent_id: hex::encode(wire.agent_id),
            machine_id: hex::encode(wire.machine_id),
            user_id: wire.user_id.map(hex::encode),
            addresses: wire.addresses,
            groups: wire
                .groups
                .into_iter()
                .map(|g| CardGroup {
                    name: g.name,
                    invite_link: g.invite_link,
                })
                .collect(),
            stores: wire
                .stores
                .into_iter()
                .map(|s| CardStore {
                    name: s.name,
                    topic: s.topic,
                })
                .collect(),
            created_at: wire.created_at,
            dm_capabilities,
            agent_public_key: wire.agent_public_key.map(hex::encode),
            signature: wire.signature.map(hex::encode),
            owner_name: wire.owner_name,
            signature_scheme: wire.signature_scheme,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agent(n: u8) -> AgentId {
        AgentId([n; 32])
    }

    #[test]
    fn test_new_card() {
        let card = AgentCard::new("David".to_string(), &agent(1), &hex::encode([2u8; 32]));
        assert_eq!(card.display_name, "David");
        assert_eq!(card.agent_id.len(), 64);
        assert_eq!(card.machine_id.len(), 64);
        assert!(card.user_id.is_none());
        assert!(card.addresses.is_empty());
        assert!(card.groups.is_empty());
        assert!(card.created_at > 0);
    }

    #[test]
    fn test_link_roundtrip() {
        let mut card = AgentCard::new("Alice".to_string(), &agent(1), &hex::encode([2u8; 32]));
        card.user_id = Some(hex::encode([3u8; 32]));
        card.addresses = vec!["1.2.3.4:5483".to_string()];
        card.groups.push(CardGroup {
            name: "Team".to_string(),
            invite_link: "x0x://invite/abc123".to_string(),
        });
        card.stores.push(CardStore {
            name: "Shared".to_string(),
            topic: "shared-kv".to_string(),
        });

        let link = card.to_link();
        assert!(link.starts_with("x0x://agent/"));

        let restored = AgentCard::from_link(&link).expect("parse");
        assert_eq!(card.display_name, restored.display_name);
        assert_eq!(card.agent_id, restored.agent_id);
        assert_eq!(card.machine_id, restored.machine_id);
        assert_eq!(card.user_id, restored.user_id);
        assert_eq!(card.addresses, restored.addresses);
        assert_eq!(card.groups.len(), 1);
        assert_eq!(card.stores.len(), 1);
    }

    #[test]
    fn test_from_link_raw_base64() {
        let card = AgentCard::new("Bob".to_string(), &agent(5), &hex::encode([6u8; 32]));
        let link = card.to_link();
        let raw = link.strip_prefix("x0x://agent/").expect("prefix");
        let restored = AgentCard::from_link(raw).expect("parse raw");
        assert_eq!(card.agent_id, restored.agent_id);
    }

    #[test]
    fn test_from_link_strips_crlf_line_wraps_and_spaces() {
        let kp = AgentKeypair::generate().expect("kp");
        let mut card = AgentCard::new(
            "Wrapped".to_string(),
            &kp.agent_id(),
            &hex::encode([7u8; 32]),
        );
        card.addresses = vec!["198.51.100.10:5483".to_string()];
        card.sign(&kp).expect("sign");

        let link = card.to_link();
        let body = link.strip_prefix("x0x://agent/").expect("prefix");
        let chunks: Vec<&str> = body
            .as_bytes()
            .chunks(76)
            .map(|c| std::str::from_utf8(c).expect("ascii"))
            .collect();
        let crlf_wrapped = format!("  x0x://agent/{}\r\n ", chunks.join("\r\n  \t"));
        let restored = AgentCard::from_link(&crlf_wrapped).expect("parse CRLF-wrapped link");
        assert_eq!(restored.agent_id, card.agent_id);
        assert_eq!(restored.display_name, "Wrapped");
        restored
            .verify_signature()
            .expect("signature verifies after stripping whitespace");

        let raw_spaced = chunks.join(" \n\t\r\n ");
        let restored_raw = AgentCard::from_link(&raw_spaced).expect("parse wrapped raw base64");
        assert_eq!(restored_raw.agent_id, card.agent_id);
        restored_raw
            .verify_signature()
            .expect("raw wrapped signature verifies");
    }

    #[test]
    fn test_from_link_invalid() {
        assert!(AgentCard::from_link("garbage!!!").is_err());
    }

    #[test]
    fn test_short_display() {
        let card = AgentCard::new("David".to_string(), &agent(1), &hex::encode([2u8; 32]));
        let display = card.short_display();
        assert!(display.starts_with("David ("));
        assert!(display.contains('…'));
    }

    #[test]
    fn test_minimal_card_no_optional_fields() {
        let card = AgentCard::new("Minimal".to_string(), &agent(1), &hex::encode([2u8; 32]));
        let json = serde_json::to_string(&card).expect("serialize");
        assert!(!json.contains("user_id"));
        assert!(!json.contains("groups"));
        assert!(!json.contains("stores"));
    }

    #[test]
    fn test_sign_and_verify_roundtrip() {
        let kp = AgentKeypair::generate().expect("keypair");
        let mut card = AgentCard::new(
            "Signer".to_string(),
            &kp.agent_id(),
            &hex::encode([9u8; 32]),
        );
        card.addresses = vec!["1.2.3.4:5483".to_string()];
        card.sign(&kp).expect("sign");
        assert!(card.signature.is_some());
        assert!(card.agent_public_key.is_some());
        card.verify_signature().expect("verify");
    }

    #[test]
    fn test_signature_detects_tamper() {
        let kp = AgentKeypair::generate().expect("keypair");
        let mut card = AgentCard::new(
            "Signer".to_string(),
            &kp.agent_id(),
            &hex::encode([9u8; 32]),
        );
        card.sign(&kp).expect("sign");

        let mut bad = card.clone();
        bad.display_name = "Mallory".to_string();
        assert!(bad.verify_signature().is_err());

        let mut bad = card.clone();
        bad.addresses.push("9.9.9.9:1".to_string());
        assert!(bad.verify_signature().is_err());
    }

    #[test]
    fn test_signature_rejects_forged_pubkey() {
        let kp = AgentKeypair::generate().expect("kp");
        let other = AgentKeypair::generate().expect("kp2");
        let mut card = AgentCard::new(
            "Signer".to_string(),
            &kp.agent_id(),
            &hex::encode([9u8; 32]),
        );
        card.sign(&kp).expect("sign");
        card.agent_public_key = Some(hex::encode(other.public_key().as_bytes()));
        assert!(card.verify_signature().is_err());
    }

    #[test]
    fn test_unsigned_legacy_card_parses_but_verify_fails() {
        let card = AgentCard::new("Legacy".to_string(), &agent(1), &hex::encode([2u8; 32]));
        assert!(card.signature.is_none());
        assert!(card.verify_signature().is_err());
        let link = card.to_link();
        let restored = AgentCard::from_link(&link).expect("parse");
        assert!(restored.signature.is_none());
    }

    #[test]
    fn test_signed_card_link_roundtrip_verifies() {
        let kp = AgentKeypair::generate().expect("kp");
        let mut card = AgentCard::new(
            "Signer".to_string(),
            &kp.agent_id(),
            &hex::encode([9u8; 32]),
        );
        card.stores.push(CardStore {
            name: "s".to_string(),
            topic: "t".to_string(),
        });
        card.sign(&kp).expect("sign");
        let link = card.to_link();
        let restored = AgentCard::from_link(&link).expect("parse");
        restored
            .verify_signature()
            .expect("verify after link roundtrip");
    }

    #[test]
    fn signable_bytes_v1_matches_frozen_pre0036_vector() {
        let mut card = AgentCard::new("fae".to_string(), &agent(1), &hex::encode([2u8; 32]));
        card.addresses = vec!["203.0.113.7:5483".to_string()];
        card.created_at = 1_700_000_000;
        card.dm_capabilities = None;
        card.agent_public_key = Some("aabb".to_string());
        card.owner_name = Some("David Irvine".to_string());
        card.signature_scheme = Some(AGENT_CARD_SIGNATURE_SCHEME_V2.to_string());
        const FROZEN_PRE0036: &[u8] = &[
            120, 48, 120, 45, 97, 103, 101, 110, 116, 45, 99, 97, 114, 100, 45, 118, 49, 3, 0, 0,
            0, 102, 97, 101, 64, 0, 0, 0, 48, 49, 48, 49, 48, 49, 48, 49, 48, 49, 48, 49, 48, 49,
            48, 49, 48, 49, 48, 49, 48, 49, 48, 49, 48, 49, 48, 49, 48, 49, 48, 49, 48, 49, 48, 49,
            48, 49, 48, 49, 48, 49, 48, 49, 48, 49, 48, 49, 48, 49, 48, 49, 48, 49, 48, 49, 48, 49,
            48, 49, 48, 49, 48, 49, 64, 0, 0, 0, 48, 50, 48, 50, 48, 50, 48, 50, 48, 50, 48, 50,
            48, 50, 48, 50, 48, 50, 48, 50, 48, 50, 48, 50, 48, 50, 48, 50, 48, 50, 48, 50, 48, 50,
            48, 50, 48, 50, 48, 50, 48, 50, 48, 50, 48, 50, 48, 50, 48, 50, 48, 50, 48, 50, 48, 50,
            48, 50, 48, 50, 48, 50, 48, 50, 0, 0, 0, 0, 1, 0, 0, 0, 16, 0, 0, 0, 50, 48, 51, 46,
            48, 46, 49, 49, 51, 46, 55, 58, 53, 52, 56, 51, 0, 0, 0, 0, 0, 0, 0, 0, 0, 241, 83,
            101, 0, 0, 0, 0, 1, 0, 0, 0, 0, 4, 0, 0, 0, 97, 97, 98, 98,
        ];
        assert_eq!(
            card.signable_bytes(),
            FROZEN_PRE0036,
            "v1 bytes must stay byte-identical to the pre-0036 encoder"
        );
    }

    #[test]
    fn test_owner_name_is_signed_under_v2_domain_and_round_trips() {
        let kp = AgentKeypair::generate().expect("kp");
        let mut card = AgentCard::new("fae".to_string(), &kp.agent_id(), &hex::encode([9u8; 32]));
        card.owner_name = Some("David Irvine".to_string());
        card.sign(&kp).expect("sign");
        assert_eq!(
            card.signature_scheme.as_deref(),
            Some(AGENT_CARD_SIGNATURE_SCHEME_V2)
        );
        assert!(card.verify_signature().is_ok());

        let restored = AgentCard::from_link(&card.to_link()).expect("parse");
        assert_eq!(restored.owner_name.as_deref(), Some("David Irvine"));
        assert_eq!(
            restored.signature_scheme.as_deref(),
            Some(AGENT_CARD_SIGNATURE_SCHEME_V2)
        );
        restored.verify_signature().expect("named card verifies");

        let mut bad = restored.clone();
        bad.owner_name = Some("Mallory".to_string());
        assert!(bad.verify_signature().is_err());

        let mut stripped = restored;
        stripped.signature_scheme = None;
        assert!(
            stripped.verify_signature().is_err(),
            "scheme strip must not downgrade to a passing v1 verify"
        );
    }

    #[test]
    fn test_v1_card_with_injected_owner_name_is_rejected() {
        let kp = AgentKeypair::generate().expect("kp");
        let mut card = AgentCard::new("fae".to_string(), &kp.agent_id(), &hex::encode([9u8; 32]));
        card.sign(&kp).expect("sign");
        assert!(card.signature_scheme.is_none());
        assert!(card.verify_signature().is_ok());

        let mut forged = card;
        forged.owner_name = Some("Mallory".to_string());
        let err = forged
            .verify_signature()
            .expect_err("v1 card + unsigned owner_name must be rejected");
        assert!(
            err.to_string().contains("unsigned owner_name"),
            "error names the reason: {err}"
        );
    }

    #[test]
    fn test_ownerless_card_stays_v1_and_verifies_like_pre0036() {
        let kp = AgentKeypair::generate().expect("kp");
        let mut card = AgentCard::new("fae".to_string(), &kp.agent_id(), &hex::encode([9u8; 32]));
        card.sign(&kp).expect("sign");
        assert!(card.owner_name.is_none());
        assert!(card.signature_scheme.is_none());
        assert!(card.verify_signature().is_ok());
        let restored = AgentCard::from_link(&card.to_link()).expect("parse");
        restored
            .verify_signature()
            .expect("ownerless card round-trips as v1");
    }

    #[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
    struct V0404DmCapabilities {
        max_protocol_version: u16,
        gossip_inbox: bool,
        kem_algorithm: String,
        max_envelope_bytes: usize,
        #[serde(default)]
        kem_public_key: Vec<u8>,
    }

    #[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
    struct V0404CardGroup {
        name: String,
        invite_link: String,
    }

    #[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
    struct V0404CardStore {
        name: String,
        topic: String,
    }

    #[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
    struct V0404AgentCard {
        display_name: String,
        agent_id: String,
        machine_id: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        user_id: Option<String>,
        #[serde(default)]
        addresses: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        groups: Vec<V0404CardGroup>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        stores: Vec<V0404CardStore>,
        created_at: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        dm_capabilities: Option<V0404DmCapabilities>,
        #[serde(skip_serializing_if = "Option::is_none")]
        agent_public_key: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        signature: Option<String>,
    }

    fn v0404_signable_bytes(card: &V0404AgentCard) -> Vec<u8> {
        let mut buf = Vec::with_capacity(512);
        buf.extend_from_slice(AGENT_CARD_SIGNATURE_DOMAIN);
        push_len_prefixed(&mut buf, card.display_name.as_bytes());
        push_len_prefixed(&mut buf, card.agent_id.as_bytes());
        push_len_prefixed(&mut buf, card.machine_id.as_bytes());
        push_len_prefixed(&mut buf, card.user_id.as_deref().unwrap_or("").as_bytes());
        buf.extend_from_slice(&(card.addresses.len() as u32).to_le_bytes());
        for a in &card.addresses {
            push_len_prefixed(&mut buf, a.as_bytes());
        }
        buf.extend_from_slice(&(card.groups.len() as u32).to_le_bytes());
        for g in &card.groups {
            push_len_prefixed(&mut buf, g.name.as_bytes());
            push_len_prefixed(&mut buf, g.invite_link.as_bytes());
        }
        buf.extend_from_slice(&(card.stores.len() as u32).to_le_bytes());
        for s in &card.stores {
            push_len_prefixed(&mut buf, s.name.as_bytes());
            push_len_prefixed(&mut buf, s.topic.as_bytes());
        }
        buf.extend_from_slice(&card.created_at.to_le_bytes());
        let dm_bytes = bincode::serialize(&card.dm_capabilities).unwrap_or_default();
        push_len_prefixed(&mut buf, &dm_bytes);
        push_len_prefixed(
            &mut buf,
            card.agent_public_key.as_deref().unwrap_or("").as_bytes(),
        );
        buf
    }

    fn v0404_verify_signature(card: &V0404AgentCard) -> Result<(), String> {
        let (Some(sig_hex), Some(pk_hex)) =
            (card.signature.as_ref(), card.agent_public_key.as_ref())
        else {
            return Err("agent card is not signed".to_string());
        };
        let pubkey_bytes = hex::decode(pk_hex).map_err(|e| format!("bad pubkey hex: {e}"))?;
        let pubkey =
            MlDsaPublicKey::from_bytes(&pubkey_bytes).map_err(|e| format!("bad pubkey: {e:?}"))?;
        let derived = hex::encode(ant_quic::derive_peer_id_from_public_key(&pubkey).0);
        if derived != card.agent_id {
            return Err(format!(
                "agent_id {} does not match key-derived id {derived}",
                card.agent_id
            ));
        }
        let sig_bytes = hex::decode(sig_hex).map_err(|e| format!("bad sig hex: {e}"))?;
        let sig = MlDsaSignature::from_bytes(&sig_bytes).map_err(|e| format!("bad sig: {e:?}"))?;
        verify_with_ml_dsa(&pubkey, &v0404_signable_bytes(card), &sig)
            .map_err(|e| format!("agent card verify: {e:?}"))
    }

    #[test]
    fn true_digest_card_verifies_under_frozen_v0404_decoder() {
        let kp = AgentKeypair::generate().expect("kp");
        let mut card = AgentCard::new("fae".to_string(), &kp.agent_id(), &hex::encode([9u8; 32]));
        card.addresses = vec!["203.0.113.7:5483".to_string()];
        card.groups.push(CardGroup {
            name: "grp".to_string(),
            invite_link: "x0x://invite/ab".to_string(),
        });
        card.stores.push(CardStore {
            name: "s".to_string(),
            topic: "t".to_string(),
        });
        card.dm_capabilities = Some(crate::dm::DmCapabilities::v2_durable_gossip_ready(vec![
            7u8;
            1184
        ]));
        assert!(card
            .dm_capabilities
            .as_ref()
            .is_some_and(|c| c.digest_support));
        assert!(card.owner_name.is_none(), "fixture pins the v1 domain");
        card.sign(&kp).expect("sign");

        let json = serde_json::to_string(&card).expect("card json");
        let as_old: V0404AgentCard = serde_json::from_str(&json).expect("frozen v0.40.4 decode");
        assert!(as_old.dm_capabilities.is_some());

        assert_eq!(
            v0404_signable_bytes(&as_old),
            card.signable_bytes(),
            "v0.40.4 recompute must match the frozen signed bytes"
        );
        v0404_verify_signature(&as_old).expect(
            "a digest_support=true card signed by this build must verify on a v0.40.4 peer",
        );
    }

    #[test]
    fn old_signed_card_verifies_on_new_decoder() {
        let kp = AgentKeypair::generate().expect("kp");
        let mut as_old = V0404AgentCard {
            display_name: "old".to_string(),
            agent_id: hex::encode(kp.agent_id().as_bytes()),
            machine_id: hex::encode([9u8; 32]),
            user_id: None,
            addresses: vec!["203.0.113.9:5483".to_string()],
            groups: vec![V0404CardGroup {
                name: "grp".to_string(),
                invite_link: "x0x://invite/cd".to_string(),
            }],
            stores: vec![V0404CardStore {
                name: "s".to_string(),
                topic: "t".to_string(),
            }],
            created_at: 1_700_000_999,
            dm_capabilities: Some(V0404DmCapabilities {
                max_protocol_version: 2,
                gossip_inbox: true,
                kem_algorithm: "ML-KEM-768".to_string(),
                max_envelope_bytes: crate::dm::MAX_ENVELOPE_BYTES,
                kem_public_key: vec![3u8; 1184],
            }),
            agent_public_key: Some(hex::encode(kp.public_key().as_bytes())),
            signature: None,
        };
        let bytes = v0404_signable_bytes(&as_old);
        let sig = sign_with_ml_dsa(kp.secret_key(), &bytes).expect("old-style sign");
        as_old.signature = Some(hex::encode(sig.as_bytes()));

        let json = serde_json::to_string(&as_old).expect("old card json");
        assert!(!json.contains("digest_support"));
        assert!(!json.contains("owner_name"));
        let restored: AgentCard = serde_json::from_str(&json).expect("new decode");
        assert!(restored
            .dm_capabilities
            .as_ref()
            .is_some_and(|c| !c.digest_support));
        restored
            .verify_signature()
            .expect("v0.40.4-signed card must verify on this build");
    }

    #[test]
    fn frozen_projection_is_the_only_old_compatible_encoding() {
        let caps = crate::dm::DmCapabilities::v2_durable_gossip_ready(vec![7u8; 1184]);
        let frozen = bincode::serialize(&Some(caps.clone().to_v1_wire())).expect("frozen encode");
        let full = bincode::serialize(&Some(caps)).expect("full encode");
        assert_eq!(
            frozen.len() + 1,
            full.len(),
            "the true bit appends one byte"
        );
        assert_ne!(frozen, full);
    }

    fn deterministic_keypair(seed: [u8; 32]) -> AgentKeypair {
        use fips204::traits::{KeyGen, SerDes};
        let (pk, sk) = fips204::ml_dsa_65::KG::keygen_from_seed(&seed);
        AgentKeypair::from_bytes(&pk.into_bytes(), &sk.into_bytes()).expect("seeded keypair")
    }

    fn sample_full_signed_card(with_owner: bool) -> (AgentKeypair, AgentCard) {
        let kp = deterministic_keypair([0x42; 32]);
        let mut card = AgentCard::new(
            "Alice".to_string(),
            &kp.agent_id(),
            &hex::encode([0x24u8; 32]),
        );
        card.created_at = 1_735_000_000;
        card.user_id = Some(hex::encode([0x55u8; 32]));
        card.addresses = vec![
            "203.0.113.7:5483".to_string(),
            "[2001:db8::7]:5483".to_string(),
        ];
        card.groups.push(CardGroup {
            name: "core-dev".to_string(),
            invite_link: "x0x://invite/abc123def456".to_string(),
        });
        card.stores.push(CardStore {
            name: "notes".to_string(),
            topic: "app/public-notes".to_string(),
        });
        let kem_key: Vec<u8> = (0..1184u16).map(|i| (i % 251) as u8).collect();
        let mut caps = crate::dm::DmCapabilities::v2_durable_gossip_ready(kem_key);
        caps.application_registry = crate::dm::CapabilityRegistry::default();
        card.dm_capabilities = Some(caps);
        if with_owner {
            card.owner_name = Some("Alice Example".to_string());
        }
        card.sign(&kp).expect("sign card");
        (kp, card)
    }

    #[test]
    fn v3_roundtrip_json_equality_v1_and_v2() {
        for with_owner in [false, true] {
            let (_kp, mut card) = sample_full_signed_card(with_owner);
            if !with_owner {
                if let Some(caps) = card.dm_capabilities.as_mut() {
                    caps.digest_support = false;
                }
            }
            let json_link = card.to_link();
            let v3_link = card.to_link_v3().expect("encode v3 link");

            let from_json = AgentCard::from_link(&json_link).expect("decode json link");
            let from_v3 = AgentCard::from_link(&v3_link).expect("decode v3 link");
            assert_eq!(from_v3, from_json);
            assert_eq!(from_v3, card);
            assert_eq!(from_v3.signable_bytes(), card.signable_bytes());
            assert_eq!(from_v3.signable_bytes_v2(), card.signable_bytes_v2());
            from_v3
                .verify_signature()
                .expect("v3 decoded card verifies");

            let transcoded_v3 = from_json.to_link_v3().expect("transcode to v3");
            assert_eq!(transcoded_v3, v3_link);
            let back_to_json = AgentCard::from_link(&transcoded_v3)
                .expect("decode transcoded")
                .to_link();
            assert_eq!(
                AgentCard::from_link(&back_to_json).expect("decode back_to_json"),
                card
            );

            let cli_json =
                x0x_identity::card_wire::decode_card_link_json(&v3_link).expect("cli json");
            let expected_json = serde_json::to_value(&card).expect("card json value");
            assert_eq!(cli_json, expected_json);
        }

        let mut minimal =
            AgentCard::new("Min".to_string(), &agent(0x11), &hex::encode([0x22u8; 32]));
        minimal.created_at = 1_700_000_001;
        minimal.dm_capabilities = None;
        let min_v3 = minimal.to_link_v3().expect("minimal v3");
        let min_decoded = AgentCard::from_link(&min_v3).expect("decode minimal v3");
        assert_eq!(min_decoded, minimal);
        assert_eq!(
            x0x_identity::card_wire::decode_card_link_json(&min_v3),
            Some(serde_json::to_value(&minimal).expect("minimal json"))
        );
    }

    #[test]
    fn v3_size_is_substantially_smaller_than_json() {
        let kp = deterministic_keypair([0x77; 32]);
        let mut card = AgentCard::new(
            "Alice".to_string(),
            &kp.agent_id(),
            &hex::encode([0x88u8; 32]),
        );
        card.created_at = 1_735_000_000;
        card.addresses = vec!["203.0.113.7:5483".to_string()];
        card.dm_capabilities = Some(crate::dm::DmCapabilities::v2_durable_gossip_ready(vec![
            0xAB;
            1184
        ]));
        card.sign(&kp).expect("sign");

        let json_link = card.to_link();
        let v3_link = card.to_link_v3().expect("v3 link");
        let v3_bytes = card.to_v3_bytes().expect("v3 bytes");

        eprintln!(
            "measured AgentCard link sizes: json={} bytes, v3={} bytes (raw v3={} bytes, delta={:.1}%)",
            json_link.len(),
            v3_link.len(),
            v3_bytes.len(),
            ((v3_link.len() as f64 - json_link.len() as f64) / json_link.len() as f64) * 100.0
        );

        assert_eq!(v3_bytes[0], AGENT_CARD_WIRE_V3);
        assert!(
            json_link.len() > 19_000,
            "expected ~20.7 KB JSON link, got {}",
            json_link.len()
        );
        assert!(
            v3_link.len() < 9_500,
            "expected ~8.7 KB v3 link, got {}",
            v3_link.len()
        );
        assert!(
            v3_link.len() * 2 < json_link.len(),
            "v3 link ({}) must be >50% smaller than JSON link ({})",
            v3_link.len(),
            json_link.len()
        );
    }

    #[test]
    fn v3_tamper_detection_and_trailing_bytes_rejected() {
        use base64::Engine as _;

        let (_kp, card) = sample_full_signed_card(true);
        let orig_bytes = card.to_v3_bytes().expect("v3 bytes");

        for idx in (1..orig_bytes.len()).step_by(97) {
            let mut tampered = orig_bytes.clone();
            tampered[idx] ^= 0x01;
            let link = format!(
                "{AGENT_CARD_LINK_PREFIX}{}",
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&tampered)
            );
            if let Ok(decoded) = AgentCard::from_link(&link) {
                assert!(
                    decoded.verify_signature().is_err(),
                    "byte flip at offset {idx} must invalidate signature or fail decode"
                );
            }
        }

        // ADR-0085 / A15: trailing bytes must fail closed (exact body consumption).
        let mut with_trailing = orig_bytes;
        with_trailing.push(0x00);
        let err = AgentCard::from_v3_bytes(&with_trailing).expect_err("trailing byte rejected");
        assert!(err.contains("trailing"), "unexpected error: {err}");
    }

    #[test]
    fn v3_unknown_version_and_truncated_postcard_rejected() {
        use base64::Engine as _;

        let (_kp, card) = sample_full_signed_card(false);
        let valid = card.to_v3_bytes().expect("v3 bytes");

        for bad_ver in [0x00u8, 0x01, 0x02, 0x04, 0x5B, 0x7A, 0xFF] {
            let mut payload = valid.clone();
            payload[0] = bad_ver;
            let err_bytes = AgentCard::from_v3_bytes(&payload).expect_err("bad version");
            assert!(
                err_bytes.contains("unsupported agent card version byte"),
                "{err_bytes}"
            );
            let link = format!(
                "{AGENT_CARD_LINK_PREFIX}{}",
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&payload)
            );
            let err_link = AgentCard::from_link(&link).expect_err("bad version link");
            assert!(
                err_link.contains("unsupported agent card version byte"),
                "{err_link}"
            );
        }

        assert!(AgentCard::from_v3_bytes(&[]).is_err());
        assert!(AgentCard::from_link("").is_err());
        assert!(AgentCard::from_link("x0x://agent/   ").is_err());
        for cut in (0..valid.len()).step_by(31) {
            assert!(
                AgentCard::from_v3_bytes(&valid[..cut]).is_err(),
                "truncated v3 prefix of len {cut} must fail"
            );
        }
        assert!(
            AgentCard::from_v3_bytes(&valid[..valid.len() - 1]).is_err(),
            "1-byte short v3 payload must fail"
        );

        let oversized = vec![AGENT_CARD_WIRE_V3; MAX_AGENT_CARD_DECODED_BYTES + 1];
        assert!(AgentCard::from_v3_bytes(&oversized).is_err());
        let oversized_link = format!(
            "{AGENT_CARD_LINK_PREFIX}{}",
            "A".repeat(x0x_identity::card_wire::MAX_AGENT_CARD_B64_BYTES + 1)
        );
        assert!(AgentCard::from_link(&oversized_link).is_err());
    }

    #[test]
    fn v3_whitespace_wrapped_and_raw_b64_links_decode() {
        let (_kp, card) = sample_full_signed_card(true);
        let link = card.to_link_v3().expect("v3 link");
        let raw_b64 = link.strip_prefix(AGENT_CARD_LINK_PREFIX).expect("prefix");

        let from_raw = AgentCard::from_link(raw_b64).expect("raw v3 b64");
        assert_eq!(from_raw, card);

        let wrapped_b64: String = raw_b64
            .as_bytes()
            .chunks(76)
            .map(|c| std::str::from_utf8(c).expect("ascii"))
            .collect::<Vec<_>>()
            .join("\r\n  ");
        let wrapped_link = format!("  \n\t{AGENT_CARD_LINK_PREFIX}{wrapped_b64}\r\n ");
        let from_wrapped = AgentCard::from_link(&wrapped_link).expect("wrapped v3 link");
        assert_eq!(from_wrapped, card);
        from_wrapped
            .verify_signature()
            .expect("wrapped v3 card verifies");
    }

    #[test]
    fn v3_decoder_handles_random_and_mutated_bytes_without_panic() {
        use base64::Engine as _;

        // Adversarial huge-varint prefixes claiming multi-gigabyte slices/vecs.
        let adversarial: &[&[u8]] = &[
            &[AGENT_CARD_WIRE_V3, 0xFF, 0xFF, 0xFF, 0xFF, 0x0F],
            &[AGENT_CARD_WIRE_V3, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0x0F],
            &[
                AGENT_CARD_WIRE_V3,
                0x80,
                0x80,
                0x80,
                0x80,
                0x80,
                0x80,
                0x80,
                0x80,
                0x80,
                0x02,
            ],
        ];
        for sample in adversarial {
            assert!(AgentCard::from_v3_bytes(sample).is_err());
            let link = format!(
                "{AGENT_CARD_LINK_PREFIX}{}",
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sample)
            );
            assert!(AgentCard::from_link(&link).is_err());
            assert!(x0x_identity::card_wire::decode_card_link_json(&link).is_none());
        }

        // Deterministic xorshift64 random and mutated corpus (2,048 inputs).
        let (_kp, card) = sample_full_signed_card(true);
        let base = card.to_v3_bytes().expect("v3 bytes");
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut next_u64 = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };

        for i in 0..2048usize {
            let buf = if i.is_multiple_of(2) {
                let len = (next_u64() as usize) % 512;
                let mut v = Vec::with_capacity(len + 1);
                if i.is_multiple_of(4) {
                    v.push(AGENT_CARD_WIRE_V3);
                }
                for _ in 0..len {
                    v.push(next_u64() as u8);
                }
                v
            } else {
                let cut = (next_u64() as usize) % base.len();
                let mut v = base[..cut].to_vec();
                if !v.is_empty() {
                    let pos = (next_u64() as usize) % v.len();
                    v[pos] ^= (next_u64() as u8) | 1;
                }
                v
            };

            let _ = AgentCard::from_v3_bytes(&buf);
            let link = format!(
                "{AGENT_CARD_LINK_PREFIX}{}",
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&buf)
            );
            let _ = AgentCard::from_link(&link);
            let _ = x0x_identity::card_wire::decode_card_link_json(&link);
        }
    }

    #[test]
    fn v3_golden_vector_decodes_verifies_and_reencodes_identically() {
        use base64::Engine as _;

        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/agent_card_v3_golden.bin");
        let golden = std::fs::read(&path).unwrap_or_else(|e| {
            panic!("missing golden fixture at {}: {e}", path.display());
        });
        assert_eq!(golden[0], AGENT_CARD_WIRE_V3);

        let decoded = AgentCard::from_v3_bytes(&golden).expect("decode golden v3 bytes");
        decoded
            .verify_signature()
            .expect("golden v3 card ML-DSA-65 signature verifies");
        assert_eq!(decoded.display_name, "Alice");
        assert_eq!(decoded.owner_name.as_deref(), Some("Alice Example"));
        assert_eq!(
            decoded.signature_scheme.as_deref(),
            Some(AGENT_CARD_SIGNATURE_SCHEME_V2)
        );
        assert_eq!(decoded.created_at, 1_735_000_000);
        assert_eq!(
            decoded.addresses,
            vec![
                "203.0.113.7:5483".to_string(),
                "[2001:db8::7]:5483".to_string()
            ]
        );
        assert_eq!(decoded.groups.len(), 1);
        assert_eq!(decoded.stores.len(), 1);
        assert_eq!(
            decoded
                .dm_capabilities
                .as_ref()
                .map(|c| c.kem_public_key.len()),
            Some(1184)
        );

        let reencoded = decoded.to_v3_bytes().expect("re-encode golden card");
        assert_eq!(reencoded, golden);

        let link = format!(
            "{AGENT_CARD_LINK_PREFIX}{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&golden)
        );
        assert_eq!(AgentCard::from_link(&link).expect("decode link"), decoded);
    }
}
