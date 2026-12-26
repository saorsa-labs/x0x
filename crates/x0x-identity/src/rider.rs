//! Rider delegation v2 canonical encoding and ML-DSA-65 signing.

use crate::identity::AgentKeypair;
use ant_quic::crypto::raw_public_keys::pqc::sign_with_ml_dsa;
use thiserror::Error;

/// Domain-separation tag for v2 rider delegations.
pub const RIDER_DELEGATION_V2_DOMAIN: &[u8] = b"x0x.rider-delegation.v2";

/// Domain-separation tag for v3 rider refresh proofs.
pub const RIDER_DELEGATION_V3_DOMAIN: &[u8] = b"x0x.rider-delegation.v3";

/// One store entry of a v3 refresh proof.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RiderStoreClaim {
    /// Stable group id.
    pub group: String,
    /// Store name within the group.
    pub store: String,
    /// Whether the entry includes writes.
    pub write: bool,
}

/// Error returned when signing a rider delegation fails.
#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum RiderSignError {
    /// ML-DSA-65 signing failed.
    #[error("invalid signature: {0}")]
    InvalidSignature(String),
}

/// Append a little-endian `u32` byte-length prefix followed by `s` as UTF-8 bytes.
pub fn push_len_prefixed_str(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u32).to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
}

/// Canonical v2 delegation bytes:
/// `domain || sub_agent_id || daemon_agent_id || groups || token_scopes ||
/// family_id(LE u64) || prev_token_id(LE u64) || refresh_seq(LE u64) ||
/// not_after(LE u64)`.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn rider_delegation_v2_bytes(
    sub_agent_id: &str,
    daemon_agent_id: &str,
    groups: &[String],
    token_scopes: &[String],
    family_id: u64,
    prev_token_id: u64,
    refresh_seq: u64,
    not_after: u64,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(128 + sub_agent_id.len() + daemon_agent_id.len());
    buf.extend_from_slice(RIDER_DELEGATION_V2_DOMAIN);
    push_v2_claim(
        &mut buf,
        sub_agent_id,
        daemon_agent_id,
        groups,
        token_scopes,
        family_id,
        prev_token_id,
        refresh_seq,
        not_after,
    );
    buf
}

#[allow(clippy::too_many_arguments)]
fn push_v2_claim(
    buf: &mut Vec<u8>,
    sub_agent_id: &str,
    daemon_agent_id: &str,
    groups: &[String],
    token_scopes: &[String],
    family_id: u64,
    prev_token_id: u64,
    refresh_seq: u64,
    not_after: u64,
) {
    push_len_prefixed_str(buf, sub_agent_id);
    push_len_prefixed_str(buf, daemon_agent_id);
    buf.extend_from_slice(&(groups.len() as u32).to_le_bytes());
    for group in groups {
        push_len_prefixed_str(buf, group);
    }
    buf.extend_from_slice(&(token_scopes.len() as u32).to_le_bytes());
    for scope in token_scopes {
        push_len_prefixed_str(buf, scope);
    }
    buf.extend_from_slice(&family_id.to_le_bytes());
    buf.extend_from_slice(&prev_token_id.to_le_bytes());
    buf.extend_from_slice(&refresh_seq.to_le_bytes());
    buf.extend_from_slice(&not_after.to_le_bytes());
}

/// Sign a v2 delegation capability with the sub-agent's ML-DSA-65 key.
///
/// # Errors
///
/// Returns [`RiderSignError::InvalidSignature`] when ML-DSA signing fails.
#[allow(clippy::too_many_arguments)]
pub fn sign_rider_delegation_v2(
    sub_kp: &AgentKeypair,
    daemon_agent_id: &str,
    groups: &[String],
    token_scopes: &[String],
    family_id: u64,
    prev_token_id: u64,
    refresh_seq: u64,
    not_after: u64,
) -> Result<(String, String), RiderSignError> {
    use base64::Engine as _;
    let sub_agent_id = hex::encode(sub_kp.agent_id().as_bytes());
    let payload = rider_delegation_v2_bytes(
        &sub_agent_id,
        daemon_agent_id,
        groups,
        token_scopes,
        family_id,
        prev_token_id,
        refresh_seq,
        not_after,
    );
    let sig = sign_with_ml_dsa(sub_kp.secret_key(), &payload)
        .map_err(|e| RiderSignError::InvalidSignature(format!("delegation v2 sign: {e:?}")))?;
    Ok((
        base64::engine::general_purpose::STANDARD.encode(&payload),
        hex::encode(sig.as_bytes()),
    ))
}

/// Canonical v3 refresh-proof bytes: the v3 domain, every field of
/// [`rider_delegation_v2_bytes`] after its domain, then
/// `store_count(LE u32) || (group || store || write(u8))*`.
///
/// The daemon checks this proof on refresh and never publishes it. Peers
/// only see the v2 delegation, so v0.68 receivers still verify rider sends
/// and store names stay on the daemon.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn rider_delegation_v3_bytes(
    sub_agent_id: &str,
    daemon_agent_id: &str,
    groups: &[String],
    token_scopes: &[String],
    stores: &[RiderStoreClaim],
    family_id: u64,
    prev_token_id: u64,
    refresh_seq: u64,
    not_after: u64,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(192 + sub_agent_id.len() + daemon_agent_id.len());
    buf.extend_from_slice(RIDER_DELEGATION_V3_DOMAIN);
    push_v2_claim(
        &mut buf,
        sub_agent_id,
        daemon_agent_id,
        groups,
        token_scopes,
        family_id,
        prev_token_id,
        refresh_seq,
        not_after,
    );
    buf.extend_from_slice(&(stores.len() as u32).to_le_bytes());
    for claim in stores {
        push_len_prefixed_str(&mut buf, &claim.group);
        push_len_prefixed_str(&mut buf, &claim.store);
        buf.push(u8::from(claim.write));
    }
    buf
}

/// Sign a v3 refresh proof with the sub-agent's ML-DSA-65 key. Every field
/// except `stores` must equal the v2 delegation sent in the same refresh.
///
/// # Errors
///
/// Returns [`RiderSignError::InvalidSignature`] when ML-DSA signing fails.
#[allow(clippy::too_many_arguments)]
pub fn sign_rider_delegation_v3(
    sub_kp: &AgentKeypair,
    daemon_agent_id: &str,
    groups: &[String],
    token_scopes: &[String],
    stores: &[RiderStoreClaim],
    family_id: u64,
    prev_token_id: u64,
    refresh_seq: u64,
    not_after: u64,
) -> Result<(String, String), RiderSignError> {
    use base64::Engine as _;
    let payload = rider_delegation_v3_bytes(
        &hex::encode(sub_kp.agent_id().as_bytes()),
        daemon_agent_id,
        groups,
        token_scopes,
        stores,
        family_id,
        prev_token_id,
        refresh_seq,
        not_after,
    );
    let sig = sign_with_ml_dsa(sub_kp.secret_key(), &payload)
        .map_err(|e| RiderSignError::InvalidSignature(format!("delegation v3 sign: {e:?}")))?;
    Ok((
        base64::engine::general_purpose::STANDARD.encode(&payload),
        hex::encode(sig.as_bytes()),
    ))
}
