//! Public-group message primitive (Phase E).
//!
//! Design source of truth:
//! `docs/design/named-groups-full-model.md` §"Public groups" and
//! §"Secure enforcement / apply-side validation".
//!
//! A `GroupPublicMessage` is a signed, state-bound message for groups
//! whose `confidentiality == SignedPublic`. It carries:
//!
//! - the stable `group_id`,
//! - a binding to the group state at which it was authored
//!   (`state_hash_at_send`, `revision_at_send`),
//! - author identity (ML-DSA-65 public key + derived AgentId +
//!   optional user_id),
//! - the message payload,
//! - an ML-DSA-65 signature over the canonical message bytes.
//!
//! Receivers validate via [`validate_public_message`]:
//!
//! 1. `group_id` matches the intended group.
//! 2. Confidentiality is `SignedPublic`.
//! 3. Signature verifies under `author_public_key` and the derived
//!    AgentId matches `author_agent_id`.
//! 4. Author is not currently `Banned`.
//! 5. Write-access policy is satisfied:
//!    - `MembersOnly`: author is an active member.
//!    - `ModeratedPublic`: any non-banned author (moderators remove
//!      later; this is v1 best-effort).
//!    - `AdminOnly`: author is an active member with role ≥ Admin.
//!
//! Topic convention for transport:
//! `x0x.groups.public.{group_id}`.

use crate::groups::member::{GroupMember, GroupMemberState, GroupRole};
use crate::groups::policy::{GroupConfidentiality, GroupPolicy, GroupWriteAccess};
use crate::groups::state_commit::ApplyError;
use crate::identity::AgentKeypair;
use ant_quic::crypto::raw_public_keys::pqc::{
    sign_with_ml_dsa, verify_with_ml_dsa, MlDsaSignature,
};
use ant_quic::MlDsaPublicKey;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Domain-separation tag for public-message signatures (v1 — no thread fields).
pub const PUBLIC_MESSAGE_DOMAIN: &[u8] = b"x0x.group.public-message.v1";

/// Domain-separation tag for threaded public-message signatures (v2).
///
/// Used when `thread_root` or `thread_parent` is set. Messages without thread
/// fields sign under `PUBLIC_MESSAGE_DOMAIN` and are byte-identical to v1.
pub const PUBLIC_MESSAGE_DOMAIN_V2: &[u8] = b"x0x.group.public-message.v2";

/// Domain-separation tag for attributed public-message signatures (v3).
///
/// Used when `mentions` is non-empty or `delegation_digest` is set
/// (ADR-0040). Messages without either field sign under the v1/v2 domains
/// and stay byte-identical to their pre-0040 encodings.
pub const PUBLIC_MESSAGE_DOMAIN_V3: &[u8] = b"x0x.group.public-message.v3";

/// Topic-string prefix for public-group chat.
pub const PUBLIC_GROUP_TOPIC_PREFIX: &str = "x0x.groups.public";

/// Bounded size for a single public-message body (bytes). Prevents
/// single-message floods on the public topic.
pub const MAX_PUBLIC_MESSAGE_BYTES: usize = 64 * 1024;

/// Produce the topic string for a public group's message feed.
#[must_use]
pub fn public_topic_for(group_id: &str) -> String {
    format!("{PUBLIC_GROUP_TOPIC_PREFIX}.{group_id}")
}

/// Kind of public message. Start minimal for v1 — `Chat` covers the
/// open-community case and `Announcement` is the authority-signed
/// notice variant used by `public_announce` groups.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[non_exhaustive]
pub enum GroupPublicMessageKind {
    /// Normal chat message.
    Chat,
    /// Announcement (intended for `AdminOnly` write-access groups).
    Announcement,
    /// Delegation grant (ADR-0040). The body carries the JSON serialization
    /// of a [`crate::delegation::SignedDelegation`] which is independently
    /// signed by the delegator's own key; this message is the group-bus
    /// carrier that lands the envelope in durable history.
    Delegation,
}

/// Signed, state-bound public-group message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupPublicMessage {
    pub group_id: String,
    /// Group state-hash at which this message was authored (Phase D.3).
    pub state_hash_at_send: String,
    /// Group state-revision at which this message was authored.
    pub revision_at_send: u64,
    /// Hex agent_id of the author.
    pub author_agent_id: String,
    /// Hex ML-DSA-65 public key of the author (for standalone verify).
    pub author_public_key: String,
    /// Optional linked user_id (hex).
    #[serde(default)]
    pub author_user_id: Option<String>,
    #[serde(flatten)]
    pub kind: GroupPublicMessageKind,
    /// UTF-8 message body.
    pub body: String,
    /// Unix milliseconds at send time.
    pub timestamp: u64,
    /// `msg_id` of the thread's first message (hex, 64 chars). ADR-0029.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_root: Option<String>,
    /// `msg_id` of the direct parent in the thread (hex, 64 chars). ADR-0029.
    /// When present, `thread_root` must also be present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_parent: Option<String>,
    /// Structured mentions (ADR-0040): hex AgentIds of mentioned agents.
    /// Replaces GUI string-matching — daemon-side routing uses this field.
    /// Absent/empty ⇒ v1/v2 signed bytes are unchanged.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mentions: Vec<String>,
    /// Hex BLAKE3 digest of the delegation authorizing `send_as`
    /// attribution (ADR-0040 blocker 25): the AUTHOR signs with its own key;
    /// receivers resolve actor=author, delegator=from_agent via the
    /// delegation this digest names in durable history. Absent ⇒ normal
    /// self-authored message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegation_digest: Option<String>,
    /// ADR-0039 rider provenance: present only when this message was sent
    /// through the owner's daemon by an API-key rider. The envelope rides
    /// INSIDE `signable_bytes()` — the daemon-agent signature over the
    /// message authenticates the attribution (gapcheck blocker 24: the
    /// provenance marker must be covered by the signed bytes). Additive and
    /// serde-defaulted, so pre-ADR-0039 messages (and older verifiers that
    /// drop the field) see the exact v1/v2 encoding when it is `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rider_provenance: Option<RiderProvenance>,
    /// Hex ML-DSA-65 signature over `signable_bytes()`.
    pub signature: String,
}

/// Attribution envelope for a rider-sourced send (ADR-0039, review r3).
///
/// The daemon never holds the sub-agent's secret key, so it cannot — and
/// must not — sign *as* the sub-agent. The daemon's agent key signs the
/// message, and this envelope binds, inside those signed bytes, the
/// registered sub-agent on whose behalf the send was made — **backed by
/// a cryptographic delegation** ([`RiderDelegation`]) signed by the
/// sub-agent's OWN key: the daemon may only speak for sub-agents that
/// explicitly authorized THIS daemon, scoped to named groups and
/// expiring. Receivers verify the whole chain; the asserted
/// `sub_agent_id` string alone proves nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiderProvenance {
    /// Hex `AgentId` of the registered sub-agent on whose behalf the
    /// daemon sent (must match a `mode=rider` journal record and the
    /// delegation's certified subject).
    pub sub_agent_id: String,
    /// Opaque numeric id of the rider token that authorized the send.
    pub rider_token_id: u64,
    /// SHA-256 hex of the rider token (the hashed-at-rest identifier;
    /// the token secret is never placed on the wire).
    pub rider_token_hash: String,
    /// The granted scope this send used: the target group id.
    pub scope: String,
    /// The sub-agent-signed delegation authorizing THIS daemon. Required:
    /// provenance without a verifiable delegation is exactly the forgery
    /// vector and is rejected by receivers.
    pub delegation: RiderDelegation,
}

/// A delegation-to-daemon capability signed by the SUB-AGENT's key
/// (review r3, option B): `{sub_agent_id -> daemon_agent_id, scopes,
/// not_after}`. The harness signs it once, locally, when the rider token
/// is issued; the daemon stores it with the token and embeds it in every
/// rider message. Receivers verify: (i) the embedded owner certificate
/// is valid and binds the claimed `sub_agent_id`, (ii) the capability
/// signature verifies under that certificate's agent key, (iii) the
/// capability names the message's actual signer as the delegated
/// daemon, (iv) the target group is in the capability scopes, and
/// (v) the capability has not expired.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiderDelegation {
    /// Base64 `AgentCertificate` storage bytes for the sub-agent — the
    /// self-contained trust anchor so receivers that have never seen the
    /// sub-agent can verify the chain without a blob-cache fetch
    /// (gapcheck 13: cache misses must not become fail-open pressure).
    pub cert_b64: String,
    /// Base64 canonical delegation bytes ([`rider_delegation_bytes`]).
    pub payload_b64: String,
    /// Hex ML-DSA-65 signature by the sub-agent key over the payload.
    pub signature: String,
}

/// Domain-separation tag for v1 delegation capabilities.
pub const RIDER_DELEGATION_DOMAIN: &[u8] = b"x0x.rider-delegation.v1";

pub use x0x_identity::rider::{
    rider_delegation_v2_bytes, RiderStoreClaim, RIDER_DELEGATION_V2_DOMAIN,
    RIDER_DELEGATION_V3_DOMAIN,
};

use x0x_identity::rider::push_len_prefixed_str;

/// Canonical delegation bytes:
/// `domain || len(sub_agent_id) || sub_agent_id || len(daemon_agent_id)
/// || daemon_agent_id || scope_count(LE u32) || (len+id)* ||
/// not_after(LE u64)`.
///
/// Public so harnesses build the exact bytes they sign.
#[must_use]
pub fn rider_delegation_bytes(
    sub_agent_id: &str,
    daemon_agent_id: &str,
    scopes: &[String],
    not_after: u64,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64 + sub_agent_id.len() + daemon_agent_id.len());
    buf.extend_from_slice(RIDER_DELEGATION_DOMAIN);
    push_len_prefixed_str(&mut buf, sub_agent_id);
    push_len_prefixed_str(&mut buf, daemon_agent_id);
    buf.extend_from_slice(&(scopes.len() as u32).to_le_bytes());
    for scope in scopes {
        push_len_prefixed_str(&mut buf, scope);
    }
    buf.extend_from_slice(&not_after.to_le_bytes());
    buf
}

/// The parsed delegation claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RiderDelegationClaim {
    pub sub_agent_id: String,
    pub daemon_agent_id: String,
    pub scopes: Vec<String>,
    pub not_after: u64,
}

/// Parse canonical delegation bytes back into a claim (mirrors
/// [`rider_delegation_bytes`]; rejects trailing garbage).
#[must_use]
pub fn parse_rider_delegation(payload: &[u8]) -> Option<RiderDelegationClaim> {
    let mut rest = payload;
    if rest.len() < RIDER_DELEGATION_DOMAIN.len()
        || &rest[..RIDER_DELEGATION_DOMAIN.len()] != RIDER_DELEGATION_DOMAIN
    {
        return None;
    }
    rest = &rest[RIDER_DELEGATION_DOMAIN.len()..];
    let sub_agent_id = take_len_prefixed_str(&mut rest)?;
    let daemon_agent_id = take_len_prefixed_str(&mut rest)?;
    let scope_count = u32::from_le_bytes(take_fixed(&mut rest, 4)?.try_into().ok()?) as usize;
    if scope_count > 64 {
        return None;
    }
    let mut scopes = Vec::with_capacity(scope_count);
    for _ in 0..scope_count {
        scopes.push(take_len_prefixed_str(&mut rest)?);
    }
    let not_after = u64::from_le_bytes(take_fixed(&mut rest, 8)?.try_into().ok()?);
    if !rest.is_empty() {
        return None;
    }
    Some(RiderDelegationClaim {
        sub_agent_id,
        daemon_agent_id,
        scopes,
        not_after,
    })
}

/// The parsed v2 delegation claim binding both group grants and token scopes,
/// plus the token family and monotonic refresh sequence for PoP rotation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RiderDelegationV2Claim {
    pub sub_agent_id: String,
    pub daemon_agent_id: String,
    pub groups: Vec<String>,
    pub token_scopes: Vec<String>,
    pub family_id: u64,
    pub prev_token_id: u64,
    pub refresh_seq: u64,
    pub not_after: u64,
}

/// Parse canonical v2 delegation bytes (rejects trailing bytes).
#[must_use]
pub fn parse_rider_delegation_v2(payload: &[u8]) -> Option<RiderDelegationV2Claim> {
    let mut rest = payload;
    if rest.len() < RIDER_DELEGATION_V2_DOMAIN.len()
        || &rest[..RIDER_DELEGATION_V2_DOMAIN.len()] != RIDER_DELEGATION_V2_DOMAIN
    {
        return None;
    }
    rest = &rest[RIDER_DELEGATION_V2_DOMAIN.len()..];
    let claim = take_v2_claim(&mut rest)?;
    rest.is_empty().then_some(claim)
}

/// The parsed v3 refresh proof: a v2 claim plus the store grants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RiderDelegationV3Claim {
    pub base: RiderDelegationV2Claim,
    pub stores: Vec<RiderStoreClaim>,
}

/// Parse canonical v3 refresh-proof bytes (rejects trailing bytes).
///
/// [`parse_rider_delegation_any`] does not accept v3: the proof is for the
/// issuing daemon only and is not rider provenance.
#[must_use]
pub fn parse_rider_delegation_v3(payload: &[u8]) -> Option<RiderDelegationV3Claim> {
    let mut rest = payload.strip_prefix(RIDER_DELEGATION_V3_DOMAIN)?;
    let base = take_v2_claim(&mut rest)?;
    let store_count = u32::from_le_bytes(take_fixed(&mut rest, 4)?.try_into().ok()?) as usize;
    if store_count > 64 {
        return None;
    }
    let mut stores = Vec::with_capacity(store_count);
    for _ in 0..store_count {
        let group = take_len_prefixed_str(&mut rest)?;
        let store = take_len_prefixed_str(&mut rest)?;
        let write = match take_fixed(&mut rest, 1)? {
            [0] => false,
            [1] => true,
            _ => return None,
        };
        stores.push(RiderStoreClaim {
            group,
            store,
            write,
        });
    }
    rest.is_empty()
        .then_some(RiderDelegationV3Claim { base, stores })
}

fn take_v2_claim(rest: &mut &[u8]) -> Option<RiderDelegationV2Claim> {
    let sub_agent_id = take_len_prefixed_str(rest)?;
    let daemon_agent_id = take_len_prefixed_str(rest)?;
    let group_count = u32::from_le_bytes(take_fixed(rest, 4)?.try_into().ok()?) as usize;
    if group_count > 64 {
        return None;
    }
    let mut groups = Vec::with_capacity(group_count);
    for _ in 0..group_count {
        groups.push(take_len_prefixed_str(rest)?);
    }
    let scope_count = u32::from_le_bytes(take_fixed(rest, 4)?.try_into().ok()?) as usize;
    if scope_count > 64 {
        return None;
    }
    let mut token_scopes = Vec::with_capacity(scope_count);
    for _ in 0..scope_count {
        token_scopes.push(take_len_prefixed_str(rest)?);
    }
    let family_id = u64::from_le_bytes(take_fixed(rest, 8)?.try_into().ok()?);
    let prev_token_id = u64::from_le_bytes(take_fixed(rest, 8)?.try_into().ok()?);
    let refresh_seq = u64::from_le_bytes(take_fixed(rest, 8)?.try_into().ok()?);
    let not_after = u64::from_le_bytes(take_fixed(rest, 8)?.try_into().ok()?);
    Some(RiderDelegationV2Claim {
        sub_agent_id,
        daemon_agent_id,
        groups,
        token_scopes,
        family_id,
        prev_token_id,
        refresh_seq,
        not_after,
    })
}

/// Parse either v1 or v2 delegation bytes into the common [`RiderDelegationClaim`]
/// view used by provenance verification.
#[must_use]
pub fn parse_rider_delegation_any(payload: &[u8]) -> Option<RiderDelegationClaim> {
    parse_rider_delegation(payload).or_else(|| {
        parse_rider_delegation_v2(payload).map(|v2| RiderDelegationClaim {
            sub_agent_id: v2.sub_agent_id,
            daemon_agent_id: v2.daemon_agent_id,
            scopes: v2.groups,
            not_after: v2.not_after,
        })
    })
}

/// Sign a v2 delegation capability with the sub-agent's ML-DSA-65 key.
///
/// # Errors
///
/// Returns [`ApplyError::InvalidSignature`] when ML-DSA signing fails.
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
) -> Result<(String, String), ApplyError> {
    x0x_identity::rider::sign_rider_delegation_v2(
        sub_kp,
        daemon_agent_id,
        groups,
        token_scopes,
        family_id,
        prev_token_id,
        refresh_seq,
        not_after,
    )
    .map_err(ApplyError::from)
}

fn take_fixed<'a>(rest: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    if rest.len() < n {
        return None;
    }
    let (head, tail) = rest.split_at(n);
    *rest = tail;
    Some(head)
}

fn take_len_prefixed_str(rest: &mut &[u8]) -> Option<String> {
    let len = u32::from_le_bytes(take_fixed(rest, 4)?.try_into().ok()?) as usize;
    if len > 512 {
        return None;
    }
    let bytes = take_fixed(rest, len)?;
    std::str::from_utf8(bytes).ok().map(str::to_string)
}

/// Verify a rider provenance chain against the message's actual signer.
///
/// Returns the certified `sub_agent_id` on success. Checks, in order:
/// certificate decodes + verifies + binds the claimed sub-agent;
/// delegation payload parses and re-states the same subject; the
/// delegation signature verifies under the certificate's agent key; the
/// delegation names `author_agent_id` (the daemon that actually signed
/// the message) as the delegate; the capability is unexpired at
/// `now_unix`; and `scope` (the target group) is inside the capability
/// scopes. Every failure is a string reason for logs/403 bodies.
pub fn verify_rider_provenance(
    provenance: &RiderProvenance,
    author_agent_id: &str,
    scope: &str,
    agent_revoked: bool,
    now_unix: u64,
) -> Result<String, String> {
    verify_rider_provenance_owner(provenance, author_agent_id, scope, agent_revoked, now_unix)
        .map(|(sub_agent_id, _owner)| sub_agent_id)
}

/// [`verify_rider_provenance`], and the user whose key certified the
/// sub-agent.
///
/// Any user key can sign a certificate, so a chain that verifies says only
/// that some user vouches for the sub-agent. A receiver that attributes the
/// rider to the sending daemon's owner must compare this user with that
/// owner.
pub(crate) fn verify_rider_provenance_owner(
    provenance: &RiderProvenance,
    author_agent_id: &str,
    scope: &str,
    agent_revoked: bool,
    now_unix: u64,
) -> Result<(String, crate::identity::UserId), String> {
    use base64::Engine as _;
    let cert_bytes = base64::engine::general_purpose::STANDARD
        .decode(&provenance.delegation.cert_b64)
        .map_err(|_| "delegation certificate is not valid base64".to_string())?;
    let cert = crate::identity::AgentCertificate::from_storage_bytes(&cert_bytes)
        .map_err(|e| format!("delegation certificate does not decode: {e}"))?;
    cert.verify()
        .map_err(|_| "delegation certificate fails verification".to_string())?;
    let certified_sub = cert
        .agent_id()
        .map(|id| hex::encode(id.as_bytes()))
        .map_err(|_| "delegation certificate has no agent id".to_string())?;
    if certified_sub != provenance.sub_agent_id {
        return Err("provenance sub_agent_id does not match its certificate".to_string());
    }
    let payload = base64::engine::general_purpose::STANDARD
        .decode(&provenance.delegation.payload_b64)
        .map_err(|_| "delegation payload is not valid base64".to_string())?;
    let (claim_sub, claim_daemon, claim_not_after, scope_authorized) =
        if let Some(v2) = parse_rider_delegation_v2(&payload) {
            let authorized = if scope.starts_with("dm:") {
                v2.token_scopes.iter().any(|s| s == "dm:send")
            } else {
                v2.groups.iter().any(|s| s == scope)
            };
            (
                v2.sub_agent_id,
                v2.daemon_agent_id,
                v2.not_after,
                authorized,
            )
        } else if let Some(v1) = parse_rider_delegation(&payload) {
            let authorized = v1.scopes.iter().any(|s| s == scope);
            (
                v1.sub_agent_id,
                v1.daemon_agent_id,
                v1.not_after,
                authorized,
            )
        } else {
            return Err("delegation payload does not parse".to_string());
        };
    if claim_sub != provenance.sub_agent_id {
        return Err("delegation subject differs from provenance".to_string());
    }
    if claim_daemon != author_agent_id {
        return Err(format!(
            "delegation names daemon {claim_daemon} but the message signer is {author_agent_id}"
        ));
    }
    let sig_bytes = hex::decode(&provenance.delegation.signature)
        .map_err(|_| "delegation signature is not valid hex".to_string())?;
    let sig = MlDsaSignature::from_bytes(&sig_bytes)
        .map_err(|e| format!("delegation signature does not decode: {e:?}"))?;
    let agent_pub = MlDsaPublicKey::from_bytes(cert.agent_public_key())
        .map_err(|_| "certificate agent key does not parse".to_string())?;
    verify_with_ml_dsa(&agent_pub, &payload, &sig)
        .map_err(|_| "delegation is not signed by the sub-agent's key".to_string())?;
    if now_unix >= claim_not_after {
        return Err("delegation has expired".to_string());
    }
    // A signature-only `verify` does not check `not_after`.
    if cert.is_expired(now_unix) {
        return Err("delegation certificate has expired".to_string());
    }
    if agent_revoked {
        return Err("sub-agent is revoked (ADR-0018)".to_string());
    }
    if !scope_authorized {
        return Err(if scope.starts_with("dm:") {
            "delegation does not grant dm:send".to_string()
        } else {
            "target group is not in the delegation scopes".to_string()
        });
    }
    let certifying_user = cert
        .user_id()
        .map_err(|_| "delegation certificate has no user id".to_string())?;
    Ok((certified_sub, certifying_user))
}

/// Whether `delegation` or its certificate has expired at `now_unix`. `false`
/// when either does not parse: [`verify_rider_provenance`] refuses those.
pub(crate) fn rider_delegation_expired(delegation: &RiderDelegation, now_unix: u64) -> bool {
    use base64::Engine as _;
    let decode = |b64: &str| base64::engine::general_purpose::STANDARD.decode(b64).ok();
    let claim_expired = decode(&delegation.payload_b64)
        .and_then(|payload| {
            parse_rider_delegation_v2(&payload)
                .map(|v2| v2.not_after)
                .or_else(|| parse_rider_delegation(&payload).map(|v1| v1.not_after))
        })
        .is_some_and(|not_after| now_unix >= not_after);
    claim_expired
        || decode(&delegation.cert_b64)
            .and_then(|bytes| crate::identity::AgentCertificate::from_storage_bytes(&bytes).ok())
            .is_some_and(|cert| cert.is_expired(now_unix))
}

/// Harness-side helper for the delegation flow (review r3): builds the
/// canonical capability bytes binding this keypair's agent id to
/// `daemon_agent_id` for `scopes` until `not_after`, and signs them
/// with the sub-agent key. Returns `(payload_b64, signature_hex)` for
/// the `delegation` field of `POST /owner/riders`.
///
/// # Errors
///
/// Returns [`ApplyError::InvalidSignature`] when ML-DSA signing fails.
pub fn sign_rider_delegation(
    sub_kp: &AgentKeypair,
    daemon_agent_id: &str,
    scopes: &[String],
    not_after: u64,
) -> Result<(String, String), ApplyError> {
    use base64::Engine as _;
    let sub_agent_id = hex::encode(sub_kp.agent_id().as_bytes());
    let payload = rider_delegation_bytes(&sub_agent_id, daemon_agent_id, scopes, not_after);
    let sig = sign_with_ml_dsa(sub_kp.secret_key(), &payload)
        .map_err(|e| ApplyError::InvalidSignature(format!("delegation sign: {e:?}")))?;
    Ok((
        base64::engine::general_purpose::STANDARD.encode(&payload),
        hex::encode(sig.as_bytes()),
    ))
}

/// Domain-separation tag for MLS-plane rider attribution artifacts
/// (review r4): the MLS ciphertext itself is opaque, so the daemon
/// signs a small artifact binding the rider provenance — including the
/// sub-agent-signed delegation — to the concrete (group, epoch) it was
/// encrypted under. The artifact is recorded in durable history, making
/// Home attribution cryptographic instead of a local string.
pub const RIDER_MLS_ATTRIBUTION_DOMAIN: &[u8] = b"x0x.rider.mls-attribution.v1";

/// Canonical MLS attribution bytes:
/// `domain || (len-prefixed) sub_agent_id, scope, delegation
/// cert_b64/payload_b64/signature || token_id(LE) || group || epoch(LE)
/// || blake3(ciphertext)`. The ciphertext digest (review r5) binds the
/// signature to the ACTUAL encrypted message — without it the artifact
/// attested provenance for a (group, epoch) but not for any concrete
/// ciphertext.
#[must_use]
pub fn rider_mls_attribution_bytes(
    provenance: &RiderProvenance,
    group_id: &str,
    epoch: u64,
    ciphertext: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(256 + provenance.delegation.cert_b64.len());
    buf.extend_from_slice(RIDER_MLS_ATTRIBUTION_DOMAIN);
    push_len_prefixed_str(&mut buf, &provenance.sub_agent_id);
    push_len_prefixed_str(&mut buf, &provenance.scope);
    push_len_prefixed_str(&mut buf, &provenance.delegation.cert_b64);
    push_len_prefixed_str(&mut buf, &provenance.delegation.payload_b64);
    push_len_prefixed_str(&mut buf, &provenance.delegation.signature);
    buf.extend_from_slice(&provenance.rider_token_id.to_le_bytes());
    push_len_prefixed_str(&mut buf, group_id);
    buf.extend_from_slice(&epoch.to_le_bytes());
    buf.extend_from_slice(blake3::hash(ciphertext).as_bytes());
    buf
}

#[cfg(test)]
mod mls_attribution_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use crate::identity::AgentKeypair;

    fn delegation_for(sub_kp: &AgentKeypair, daemon_hex: &str) -> RiderDelegation {
        use base64::Engine as _;
        let owner = crate::identity::UserKeypair::generate().unwrap();
        let cert = crate::identity::AgentCertificate::issue_for_public_key(
            &owner,
            sub_kp.public_key().as_bytes(),
            None,
        )
        .unwrap();
        let sub_hex = hex::encode(sub_kp.agent_id().as_bytes());
        let scopes = vec!["mls-group".to_string()];
        let not_after = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 3_600;
        let payload = rider_delegation_bytes(&sub_hex, daemon_hex, &scopes, not_after);
        let sig = sign_with_ml_dsa(sub_kp.secret_key(), &payload).unwrap();
        RiderDelegation {
            cert_b64: base64::engine::general_purpose::STANDARD
                .encode(cert.to_storage_bytes().unwrap()),
            payload_b64: base64::engine::general_purpose::STANDARD.encode(&payload),
            signature: hex::encode(sig.as_bytes()),
        }
    }

    #[test]
    fn rider_mls_attribution_is_daemon_signed_and_binds_group_and_epoch() {
        let daemon_kp = AgentKeypair::generate().unwrap();
        let sub_kp = AgentKeypair::generate().unwrap();
        let daemon_hex = hex::encode(daemon_kp.agent_id().as_bytes());
        let prov = RiderProvenance {
            sub_agent_id: hex::encode(sub_kp.agent_id().as_bytes()),
            rider_token_id: 7,
            rider_token_hash: "ab".repeat(32),
            scope: "mls-group".to_string(),
            delegation: delegation_for(&sub_kp, &daemon_hex),
        };
        let bytes = rider_mls_attribution_bytes(&prov, "mls-group", 42, b"ciphertext");
        let sig = sign_with_ml_dsa(daemon_kp.secret_key(), &bytes).unwrap();
        assert!(ant_quic::crypto::raw_public_keys::pqc::verify_with_ml_dsa(
            daemon_kp.public_key(),
            &bytes,
            &sig
        )
        .is_ok());
        let tampered = rider_mls_attribution_bytes(&prov, "mls-group", 43, b"ciphertext");
        assert!(
            ant_quic::crypto::raw_public_keys::pqc::verify_with_ml_dsa(
                daemon_kp.public_key(),
                &tampered,
                &sig
            )
            .is_err(),
            "epoch drift must invalidate the attribution signature"
        );
        let tampered = rider_mls_attribution_bytes(&prov, "other-group", 42, b"ciphertext");
        assert!(
            ant_quic::crypto::raw_public_keys::pqc::verify_with_ml_dsa(
                daemon_kp.public_key(),
                &tampered,
                &sig
            )
            .is_err(),
            "group drift must invalidate the attribution signature"
        );
        let tampered = rider_mls_attribution_bytes(&prov, "mls-group", 42, b"other-ciphertext");
        assert!(
            ant_quic::crypto::raw_public_keys::pqc::verify_with_ml_dsa(
                daemon_kp.public_key(),
                &tampered,
                &sig
            )
            .is_err(),
            "ciphertext drift must invalidate the attribution signature"
        );
    }

    #[test]
    fn rider_provenance_dies_with_cert_expiry_and_revocation() {
        let daemon_kp = AgentKeypair::generate().unwrap();
        let sub_kp = AgentKeypair::generate().unwrap();
        let daemon_hex = hex::encode(daemon_kp.agent_id().as_bytes());
        let prov = RiderProvenance {
            sub_agent_id: hex::encode(sub_kp.agent_id().as_bytes()),
            rider_token_id: 7,
            rider_token_hash: "ab".repeat(32),
            scope: "mls-group".to_string(),
            delegation: delegation_for(&sub_kp, &daemon_hex),
        };
        let in_window = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 60;
        assert!(verify_rider_provenance(&prov, &daemon_hex, "mls-group", false, in_window).is_ok());
        assert_eq!(
            verify_rider_provenance(&prov, &daemon_hex, "mls-group", true, in_window).unwrap_err(),
            "sub-agent is revoked (ADR-0018)"
        );
        let after_expiry = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 4_000;
        assert!(
            verify_rider_provenance(&prov, &daemon_hex, "mls-group", false, after_expiry).is_err(),
            "delegation expiry must be enforced"
        );

        use base64::Engine as _;
        let owner = crate::identity::UserKeypair::generate().unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let expired_cert = crate::identity::AgentCertificate::issue_for_public_key(
            &owner,
            sub_kp.public_key().as_bytes(),
            Some(now - 3_600),
        )
        .unwrap();
        let sub_hex = hex::encode(sub_kp.agent_id().as_bytes());
        let payload = rider_delegation_bytes(
            &sub_hex,
            &daemon_hex,
            &["mls-group".to_string()],
            now + 3_600,
        );
        let sig = sign_with_ml_dsa(sub_kp.secret_key(), &payload).unwrap();
        let prov = RiderProvenance {
            sub_agent_id: sub_hex,
            rider_token_id: 8,
            rider_token_hash: "cd".repeat(32),
            scope: "mls-group".to_string(),
            delegation: RiderDelegation {
                cert_b64: base64::engine::general_purpose::STANDARD
                    .encode(expired_cert.to_storage_bytes().unwrap()),
                payload_b64: base64::engine::general_purpose::STANDARD.encode(&payload),
                signature: hex::encode(sig.as_bytes()),
            },
        };
        assert_eq!(
            verify_rider_provenance(&prov, &daemon_hex, "mls-group", false, now).unwrap_err(),
            "delegation certificate has expired"
        );
    }
}

impl GroupPublicMessage {
    /// Canonical bytes signed by the author to produce `signature`.
    ///
    /// Includes every field except `signature` itself.
    ///
    /// **Compatibility rule (ADR-0029):** when both `thread_root` and
    /// `thread_parent` are `None`, the output is byte-identical to the
    /// pre-threading v1 encoding (same domain, no thread suffix). When
    /// either field is `Some`, the v2 domain is used and both thread
    /// fields are appended length-prefixed after `timestamp` (absent ⇒
    /// empty string).
    #[must_use]
    pub fn signable_bytes(&self) -> Vec<u8> {
        let threaded = self.thread_root.is_some() || self.thread_parent.is_some();
        let attributed = !self.mentions.is_empty()
            || self
                .delegation_digest
                .as_deref()
                .is_some_and(|d| !d.is_empty());
        let mut buf = Vec::with_capacity(512 + self.body.len());
        buf.extend_from_slice(if attributed {
            PUBLIC_MESSAGE_DOMAIN_V3
        } else if threaded {
            PUBLIC_MESSAGE_DOMAIN_V2
        } else {
            PUBLIC_MESSAGE_DOMAIN
        });
        push_len_prefixed(&mut buf, self.group_id.as_bytes());
        push_len_prefixed(&mut buf, self.state_hash_at_send.as_bytes());
        buf.extend_from_slice(&self.revision_at_send.to_le_bytes());
        push_len_prefixed(&mut buf, self.author_agent_id.as_bytes());
        push_len_prefixed(&mut buf, self.author_public_key.as_bytes());
        push_len_prefixed(
            &mut buf,
            self.author_user_id.as_deref().unwrap_or("").as_bytes(),
        );
        let kind_bytes = bincode::serialize(&self.kind).unwrap_or_default();
        push_len_prefixed(&mut buf, &kind_bytes);
        push_len_prefixed(&mut buf, self.body.as_bytes());
        buf.extend_from_slice(&self.timestamp.to_le_bytes());
        if threaded {
            push_len_prefixed(
                &mut buf,
                self.thread_root.as_deref().unwrap_or("").as_bytes(),
            );
            push_len_prefixed(
                &mut buf,
                self.thread_parent.as_deref().unwrap_or("").as_bytes(),
            );
        }
        if attributed {
            push_len_prefixed(
                &mut buf,
                self.delegation_digest.as_deref().unwrap_or("").as_bytes(),
            );
            buf.extend_from_slice(&(self.mentions.len() as u32).to_le_bytes());
            for mention in &self.mentions {
                push_len_prefixed(&mut buf, mention.as_bytes());
            }
        }
        if let Some(prov) = &self.rider_provenance {
            push_len_prefixed(&mut buf, prov.sub_agent_id.as_bytes());
            buf.extend_from_slice(&prov.rider_token_id.to_le_bytes());
            push_len_prefixed(&mut buf, prov.rider_token_hash.as_bytes());
            push_len_prefixed(&mut buf, prov.scope.as_bytes());
            push_len_prefixed(&mut buf, prov.delegation.cert_b64.as_bytes());
            push_len_prefixed(&mut buf, prov.delegation.payload_b64.as_bytes());
            push_len_prefixed(&mut buf, prov.delegation.signature.as_bytes());
        }
        buf
    }

    /// Stable message identity: lowercase hex of `BLAKE3(signable_bytes())`.
    ///
    /// 64 hex characters. Deterministic and recomputable by any verifier.
    /// Analogous to Nostr's `event.id`. ADR-0029.
    #[must_use]
    pub fn msg_id(&self) -> String {
        hex::encode(blake3::hash(&self.signable_bytes()).as_bytes())
    }

    /// Build and sign a new public message.
    ///
    /// Pass `thread_root` / `thread_parent` to produce a v2-domain threaded
    /// message (ADR-0029); both `None` produces a v1-compatible message.
    /// Pass `rider_provenance` to stamp ADR-0039 attribution inside the
    /// signed bytes (owner sends pass `None` and produce the exact legacy
    /// encoding).
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        group_id: String,
        state_hash_at_send: String,
        revision_at_send: u64,
        keypair: &AgentKeypair,
        author_user_id: Option<String>,
        kind: GroupPublicMessageKind,
        body: String,
        timestamp: u64,
        thread_root: Option<String>,
        thread_parent: Option<String>,
        rider_provenance: Option<RiderProvenance>,
    ) -> Result<Self, ApplyError> {
        Self::sign_with_attribution(
            group_id,
            state_hash_at_send,
            revision_at_send,
            keypair,
            author_user_id,
            kind,
            body,
            timestamp,
            thread_root,
            thread_parent,
            Vec::new(),
            None,
            rider_provenance,
        )
    }

    /// Build and sign a public message with structured attribution
    /// (ADR-0040).
    ///
    /// `mentions` carries hex AgentIds for daemon-side mention routing;
    /// `delegation_digest` (hex) marks the message as sent under a
    /// delegation's `send_as` authority. Either being non-empty selects the
    /// v3 signing domain; both empty yields a byte-identical v1/v2 message.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_with_attribution(
        group_id: String,
        state_hash_at_send: String,
        revision_at_send: u64,
        keypair: &AgentKeypair,
        author_user_id: Option<String>,
        kind: GroupPublicMessageKind,
        body: String,
        timestamp: u64,
        thread_root: Option<String>,
        thread_parent: Option<String>,
        mentions: Vec<String>,
        delegation_digest: Option<String>,
        rider_provenance: Option<RiderProvenance>,
    ) -> Result<Self, ApplyError> {
        let author_agent_id = hex::encode(keypair.agent_id().as_bytes());
        let author_public_key = hex::encode(keypair.public_key().as_bytes());
        let mut msg = Self {
            group_id,
            state_hash_at_send,
            revision_at_send,
            author_agent_id,
            author_public_key,
            author_user_id,
            kind,
            body,
            timestamp,
            thread_root,
            thread_parent,
            mentions,
            delegation_digest,
            rider_provenance,
            signature: String::new(),
        };
        let sig = sign_with_ml_dsa(keypair.secret_key(), &msg.signable_bytes())
            .map_err(|e| ApplyError::InvalidSignature(format!("public-msg sign: {e:?}")))?;
        msg.signature = hex::encode(sig.as_bytes());
        Ok(msg)
    }

    /// Verify the message signature and the `author_agent_id` ↔ key
    /// binding. Does **not** perform authorisation checks — that is
    /// done in [`validate_public_message`] against the current group
    /// view.
    pub fn verify_signature(&self) -> Result<(), ApplyError> {
        if self.signature.is_empty() || self.author_public_key.is_empty() {
            return Err(ApplyError::InvalidSignature("missing signature".into()));
        }
        let pubkey_bytes = hex::decode(&self.author_public_key)
            .map_err(|e| ApplyError::InvalidSignature(format!("bad pubkey hex: {e}")))?;
        let pubkey = MlDsaPublicKey::from_bytes(&pubkey_bytes)
            .map_err(|e| ApplyError::InvalidSignature(format!("bad pubkey: {e:?}")))?;
        let derived = hex::encode(ant_quic::derive_peer_id_from_public_key(&pubkey).0);
        if derived != self.author_agent_id {
            return Err(ApplyError::InvalidSignature(format!(
                "author_agent_id {} != derived {}",
                self.author_agent_id, derived
            )));
        }
        let sig_bytes = hex::decode(&self.signature)
            .map_err(|e| ApplyError::InvalidSignature(format!("bad sig hex: {e}")))?;
        let sig = MlDsaSignature::from_bytes(&sig_bytes)
            .map_err(|e| ApplyError::InvalidSignature(format!("bad sig: {e:?}")))?;
        verify_with_ml_dsa(&pubkey, &self.signable_bytes(), &sig)
            .map_err(|e| ApplyError::InvalidSignature(format!("public-msg verify failed: {e:?}")))
    }
}

fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    buf.extend_from_slice(bytes);
}

fn validate_thread_hex(field: &'static str, value: &str) -> Result<(), IngestError> {
    if value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        Ok(())
    } else {
        Err(IngestError::InvalidThreadField {
            field,
            value: value.to_string(),
        })
    }
}

/// Errors from public-message ingest validation.
#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum IngestError {
    #[error("group_id mismatch: expected {expected}, got {got}")]
    GroupIdMismatch { expected: String, got: String },

    #[error("confidentiality mismatch: group is not SignedPublic")]
    ConfidentialityMismatch,

    #[error("message exceeds size bound ({size} > {max})")]
    MessageTooLarge { size: usize, max: usize },

    #[error("invalid signature: {0}")]
    InvalidSignature(String),

    #[error("author is banned in this group")]
    AuthorBanned,

    #[error("write-policy violation under {policy:?}: author lacks required role")]
    WritePolicyViolation { policy: GroupWriteAccess },

    /// A thread field value is not exactly 64 lowercase hex characters.
    #[error("invalid thread field '{field}': must be 64 lowercase hex chars, got '{value}'")]
    InvalidThreadField { field: &'static str, value: String },

    /// `thread_parent` is set but `thread_root` is absent.
    #[error("thread_parent requires thread_root to also be set")]
    ThreadParentWithoutRoot,

    /// A thread field references the message's own `msg_id`.
    #[error("thread field '{field}' must not equal the message's own msg_id")]
    ThreadSelfReference { field: &'static str },
    /// A delegation-carrier message also carried send-as attribution.
    #[error("delegation-kind messages must not carry delegation_digest")]
    DelegationKindMismatch,
    /// The body of a delegation-kind message is not a valid signed
    /// delegation envelope (bad JSON or failed verification).
    #[error("delegation envelope invalid: {0}")]
    InvalidDelegationEnvelope(String),
    /// A send-as message's delegation reference did not authorize it
    /// (missing, not effective, wrong delegate, wrong scope, or expired).
    #[error("send-as authorization failed: {0}")]
    SendAsUnauthorized(String),
}

/// Context passed to the ingest validator. Receivers build this from
/// their current `GroupInfo` view at apply-time.
#[derive(Debug, Clone)]
pub struct PublicIngestContext<'a> {
    pub group_id: &'a str,
    pub policy: &'a GroupPolicy,
    pub members_v2: &'a BTreeMap<String, GroupMember>,
    /// #1578 rc11 (audit): agents whose only roster row is the local
    /// join's key-only marker (`GroupInfo::join_seat_key_marker_only`)
    /// — not member seats for the delegator gate, exactly main's
    /// roster. Empty when the caller holds no marker rows.
    pub join_seat_marker_agents: BTreeSet<String>,
}

/// Validate a public-group message against the current group view.
///
/// Returns `Ok(())` if the message should be accepted and cached;
/// returns `Err` with a deterministic reason otherwise. The validator
/// is pure and side-effect-free — it does not mutate any state.
///
/// This wrapper has no ADR-0018 revocation view (tests, offline
/// replay); production ingest paths use
/// [`validate_public_message_with_revocations`].
pub fn validate_public_message(
    ctx: &PublicIngestContext<'_>,
    msg: &GroupPublicMessage,
) -> Result<(), IngestError> {
    validate_public_message_inner(ctx, msg, &BTreeSet::new())
}

/// [`validate_public_message`] with the receiver's ADR-0018 revocation
/// view (review r5): hex agent ids the local revocation set covers.
/// A rider message from a revoked sub-agent is rejected here, at
/// receive time — mirroring the sending daemon's middleware fence.
pub fn validate_public_message_with_revocations(
    ctx: &PublicIngestContext<'_>,
    msg: &GroupPublicMessage,
    revoked_agents: &std::collections::BTreeSet<String>,
) -> Result<(), IngestError> {
    validate_public_message_inner(ctx, msg, revoked_agents)
}

fn validate_public_message_inner(
    ctx: &PublicIngestContext<'_>,
    msg: &GroupPublicMessage,
    revoked_agents: &std::collections::BTreeSet<String>,
) -> Result<(), IngestError> {
    if msg.group_id != ctx.group_id {
        return Err(IngestError::GroupIdMismatch {
            expected: ctx.group_id.to_string(),
            got: msg.group_id.clone(),
        });
    }

    if ctx.policy.confidentiality != GroupConfidentiality::SignedPublic {
        return Err(IngestError::ConfidentialityMismatch);
    }

    if msg.body.len() > MAX_PUBLIC_MESSAGE_BYTES {
        return Err(IngestError::MessageTooLarge {
            size: msg.body.len(),
            max: MAX_PUBLIC_MESSAGE_BYTES,
        });
    }

    if let Some(root) = &msg.thread_root {
        validate_thread_hex("thread_root", root)?;
    }
    if let Some(parent) = &msg.thread_parent {
        validate_thread_hex("thread_parent", parent)?;
        if msg.thread_root.is_none() {
            return Err(IngestError::ThreadParentWithoutRoot);
        }
    }
    let own_id = msg.msg_id();
    if msg.thread_root.as_deref() == Some(own_id.as_str()) {
        return Err(IngestError::ThreadSelfReference {
            field: "thread_root",
        });
    }
    if msg.thread_parent.as_deref() == Some(own_id.as_str()) {
        return Err(IngestError::ThreadSelfReference {
            field: "thread_parent",
        });
    }

    for mention in &msg.mentions {
        validate_thread_hex("mentions", mention)?;
    }
    if let Some(digest) = &msg.delegation_digest {
        validate_thread_hex("delegation_digest", digest)?;
    }
    if matches!(msg.kind, GroupPublicMessageKind::Delegation) && msg.delegation_digest.is_some() {
        return Err(IngestError::DelegationKindMismatch);
    }

    msg.verify_signature()
        .map_err(|e| IngestError::InvalidSignature(format!("{e}")))?;

    if matches!(msg.kind, GroupPublicMessageKind::Delegation) {
        let sd: crate::delegation::SignedDelegation =
            serde_json::from_str(&msg.body).map_err(|e| {
                IngestError::InvalidDelegationEnvelope(format!(
                    "body is not a signed delegation: {e}"
                ))
            })?;
        crate::delegation::verify_delegation(&sd)
            .map_err(|e| IngestError::InvalidDelegationEnvelope(format!("{e}")))?;
        if sd.delegation.group_id != msg.group_id {
            return Err(IngestError::InvalidDelegationEnvelope(format!(
                "envelope group {} does not match carrier group {}",
                sd.delegation.group_id, msg.group_id
            )));
        }
        let delegator_hex = hex::encode(sd.delegation.from_agent.as_bytes());
        if !ctx.members_v2.contains_key(&delegator_hex)
            || ctx.join_seat_marker_agents.contains(&delegator_hex)
        {
            return Err(IngestError::InvalidDelegationEnvelope(
                "delegator is not a member of this group".into(),
            ));
        }
    }
    let acting_agent = match &msg.rider_provenance {
        None => msg.author_agent_id.as_str(),
        Some(prov) => {
            if prov.scope != ctx.group_id {
                return Err(IngestError::InvalidSignature(format!(
                    "rider provenance scope {scope} does not match target group {group}",
                    scope = prov.scope,
                    group = ctx.group_id
                )));
            }
            let now_unix = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            verify_rider_provenance(
                prov,
                &msg.author_agent_id,
                &prov.scope,
                revoked_agents.contains(&prov.sub_agent_id),
                now_unix,
            )
            .map_err(IngestError::InvalidSignature)?;
            prov.sub_agent_id.as_str()
        }
    };

    if let Some(member) = ctx.members_v2.get(acting_agent) {
        if member.state == GroupMemberState::Banned {
            return Err(IngestError::AuthorBanned);
        }
    }

    let author_role = ctx
        .members_v2
        .get(acting_agent)
        .filter(|m| m.is_active())
        .map(|m| m.role);

    match ctx.policy.write_access {
        GroupWriteAccess::MembersOnly => {
            if author_role.is_none() {
                return Err(IngestError::WritePolicyViolation {
                    policy: ctx.policy.write_access,
                });
            }
        }
        GroupWriteAccess::ModeratedPublic => {}
        GroupWriteAccess::AdminOnly => match author_role {
            Some(r) if r.at_least(GroupRole::Admin) => {}
            _ => {
                return Err(IngestError::WritePolicyViolation {
                    policy: ctx.policy.write_access,
                });
            }
        },
        GroupWriteAccess::Unknown => {
            return Err(IngestError::WritePolicyViolation {
                policy: ctx.policy.write_access,
            });
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::groups::policy::{
        GroupAdmission, GroupDiscoverability, GroupPolicyPreset, GroupReadAccess,
    };

    fn make_kp() -> AgentKeypair {
        AgentKeypair::generate().unwrap()
    }

    fn active_member(hex_id: &str, role: GroupRole) -> GroupMember {
        GroupMember {
            agent_id: hex_id.to_string(),
            user_id: None,
            role,
            state: GroupMemberState::Active,
            display_name: None,
            joined_at: 0,
            updated_at: 0,
            added_by: None,
            removed_by: None,
            kem_public_key_b64: None,
            kem_key_sequence: None,
            kem_key_revision: None,
            treekem_key_package_b64: None,
            treekem_key_package_hash: None,
            certificate: None,
            certificate_missing_since_ms: None,
            certificate_digest: None,
        }
    }

    fn banned_member(hex_id: &str) -> GroupMember {
        let mut m = active_member(hex_id, GroupRole::Member);
        m.state = GroupMemberState::Banned;
        m
    }

    fn open_policy() -> GroupPolicy {
        GroupPolicyPreset::PublicOpen.to_policy()
    }

    fn announce_policy() -> GroupPolicy {
        GroupPolicyPreset::PublicAnnounce.to_policy()
    }

    fn build_signed_msg(
        kp: &AgentKeypair,
        group_id: &str,
        body: &str,
        kind: GroupPublicMessageKind,
    ) -> GroupPublicMessage {
        GroupPublicMessage::sign(
            group_id.to_string(),
            "state-hash-1".into(),
            1,
            kp,
            None,
            kind,
            body.to_string(),
            1_000,
            None,
            None,
            None,
        )
        .unwrap()
    }

    #[test]
    fn public_topic_format() {
        assert_eq!(public_topic_for("abc123"), "x0x.groups.public.abc123");
    }

    #[test]
    fn sign_and_verify_roundtrip() {
        let kp = make_kp();
        let msg = build_signed_msg(&kp, "g1", "hello", GroupPublicMessageKind::Chat);
        msg.verify_signature().unwrap();
    }

    #[test]
    fn verify_detects_body_tamper() {
        let kp = make_kp();
        let mut msg = build_signed_msg(&kp, "g1", "original", GroupPublicMessageKind::Chat);
        msg.body = "tampered".into();
        assert!(msg.verify_signature().is_err());
    }

    #[test]
    fn verify_detects_group_id_swap() {
        let kp = make_kp();
        let mut msg = build_signed_msg(&kp, "g1", "x", GroupPublicMessageKind::Chat);
        msg.group_id = "g-different".into();
        assert!(msg.verify_signature().is_err());
    }

    #[test]
    fn verify_detects_kind_change() {
        let kp = make_kp();
        let mut msg = build_signed_msg(&kp, "g1", "x", GroupPublicMessageKind::Chat);
        msg.kind = GroupPublicMessageKind::Announcement;
        assert!(msg.verify_signature().is_err());
    }

    #[test]
    fn verify_detects_author_swap() {
        let kp1 = make_kp();
        let kp2 = make_kp();
        let mut msg = build_signed_msg(&kp1, "g1", "x", GroupPublicMessageKind::Chat);
        msg.author_agent_id = hex::encode(kp2.agent_id().as_bytes());
        assert!(msg.verify_signature().is_err());
    }

    #[test]
    fn verify_detects_state_hash_tamper() {
        let kp = make_kp();
        let mut msg = build_signed_msg(&kp, "g1", "x", GroupPublicMessageKind::Chat);
        msg.state_hash_at_send = "state-hash-tampered".into();
        assert!(msg.verify_signature().is_err());
    }

    #[test]
    fn verify_detects_revision_tamper() {
        let kp = make_kp();
        let mut msg = build_signed_msg(&kp, "g1", "x", GroupPublicMessageKind::Chat);
        msg.revision_at_send = 99;
        assert!(msg.verify_signature().is_err());
    }

    #[test]
    fn verify_detects_timestamp_tamper() {
        let kp = make_kp();
        let mut msg = build_signed_msg(&kp, "g1", "x", GroupPublicMessageKind::Chat);
        msg.timestamp = 42_424;
        assert!(msg.verify_signature().is_err());
    }

    #[test]
    fn verify_detects_user_id_tamper() {
        let kp = make_kp();
        let mut msg = GroupPublicMessage::sign(
            "g1".into(),
            "state-hash-1".into(),
            1,
            &kp,
            Some("deadbeef".into()),
            GroupPublicMessageKind::Chat,
            "x".into(),
            1_000,
            None,
            None,
            None,
        )
        .unwrap();
        msg.author_user_id = Some("cafebabe".into());
        assert!(msg.verify_signature().is_err());
    }

    #[test]
    fn ingest_rejects_group_id_mismatch() {
        let kp = make_kp();
        let msg = build_signed_msg(&kp, "g1", "x", GroupPublicMessageKind::Chat);
        let policy = open_policy();
        let members = BTreeMap::new();
        let ctx = PublicIngestContext {
            group_id: "g-different",
            policy: &policy,
            members_v2: &members,
            join_seat_marker_agents: BTreeSet::new(),
        };
        assert!(matches!(
            validate_public_message(&ctx, &msg).unwrap_err(),
            IngestError::GroupIdMismatch { .. }
        ));
    }

    #[test]
    fn ingest_rejects_mls_encrypted_group() {
        let kp = make_kp();
        let msg = build_signed_msg(&kp, "g1", "x", GroupPublicMessageKind::Chat);
        let mut policy = open_policy();
        policy.confidentiality = GroupConfidentiality::MlsEncrypted;
        let members = BTreeMap::new();
        let ctx = PublicIngestContext {
            group_id: "g1",
            policy: &policy,
            members_v2: &members,
            join_seat_marker_agents: BTreeSet::new(),
        };
        assert!(matches!(
            validate_public_message(&ctx, &msg).unwrap_err(),
            IngestError::ConfidentialityMismatch
        ));
    }

    #[test]
    fn ingest_rejects_oversized_body() {
        let kp = make_kp();
        let huge = "a".repeat(MAX_PUBLIC_MESSAGE_BYTES + 1);
        let msg = build_signed_msg(&kp, "g1", &huge, GroupPublicMessageKind::Chat);
        let policy = open_policy();
        let members = BTreeMap::new();
        let ctx = PublicIngestContext {
            group_id: "g1",
            policy: &policy,
            members_v2: &members,
            join_seat_marker_agents: BTreeSet::new(),
        };
        assert!(matches!(
            validate_public_message(&ctx, &msg).unwrap_err(),
            IngestError::MessageTooLarge { .. }
        ));
    }

    #[test]
    fn ingest_members_only_accepts_active_member() {
        let kp = make_kp();
        let hex_id = hex::encode(kp.agent_id().as_bytes());
        let msg = build_signed_msg(&kp, "g1", "x", GroupPublicMessageKind::Chat);
        let policy = open_policy();
        let mut members = BTreeMap::new();
        members.insert(hex_id.clone(), active_member(&hex_id, GroupRole::Member));
        let ctx = PublicIngestContext {
            group_id: "g1",
            policy: &policy,
            members_v2: &members,
            join_seat_marker_agents: BTreeSet::new(),
        };
        validate_public_message(&ctx, &msg).unwrap();
    }

    #[test]
    fn ingest_members_only_rejects_non_member() {
        let kp = make_kp();
        let msg = build_signed_msg(&kp, "g1", "x", GroupPublicMessageKind::Chat);
        let policy = open_policy();
        let members = BTreeMap::new();
        let ctx = PublicIngestContext {
            group_id: "g1",
            policy: &policy,
            members_v2: &members,
            join_seat_marker_agents: BTreeSet::new(),
        };
        let err = validate_public_message(&ctx, &msg).unwrap_err();
        assert!(matches!(err, IngestError::WritePolicyViolation { .. }));
    }

    fn make_delegation(
        sub_kp: &AgentKeypair,
        daemon_hex: &str,
        scopes: &[&str],
    ) -> RiderDelegation {
        use base64::Engine as _;
        let owner = crate::identity::UserKeypair::generate().unwrap();
        let cert = crate::identity::AgentCertificate::issue_for_public_key(
            &owner,
            sub_kp.public_key().as_bytes(),
            None,
        )
        .unwrap();
        let sub_hex = hex::encode(sub_kp.agent_id().as_bytes());
        let scopes: Vec<String> = scopes.iter().map(|s| (*s).to_string()).collect();
        let not_after = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 3_600;
        let payload = rider_delegation_bytes(&sub_hex, daemon_hex, &scopes, not_after);
        let sig = sign_with_ml_dsa(sub_kp.secret_key(), &payload).unwrap();
        RiderDelegation {
            cert_b64: base64::engine::general_purpose::STANDARD
                .encode(cert.to_storage_bytes().unwrap()),
            payload_b64: base64::engine::general_purpose::STANDARD.encode(&payload),
            signature: hex::encode(sig.as_bytes()),
        }
    }

    #[test]
    fn ingest_enforces_policy_against_rider_provenance_sub_agent() {
        let daemon_kp = make_kp();
        let sub_kp = make_kp();
        let daemon_hex = hex::encode(daemon_kp.agent_id().as_bytes());
        let sub_hex = hex::encode(sub_kp.agent_id().as_bytes());
        let delegation = make_delegation(&sub_kp, &daemon_hex, &["g1"]);
        let msg = GroupPublicMessage::sign(
            "g1".into(),
            "state-hash-1".into(),
            1,
            &daemon_kp,
            None,
            GroupPublicMessageKind::Chat,
            "x".into(),
            1_000,
            None,
            None,
            Some(RiderProvenance {
                sub_agent_id: sub_hex.clone(),
                rider_token_id: 1,
                rider_token_hash: "ab".repeat(32),
                scope: "g1".into(),
                delegation,
            }),
        )
        .unwrap();
        let policy = open_policy();

        let mut members = BTreeMap::new();
        members.insert(
            daemon_hex.clone(),
            active_member(&daemon_hex, GroupRole::Admin),
        );
        let ctx = PublicIngestContext {
            group_id: "g1",
            policy: &policy,
            members_v2: &members,
            join_seat_marker_agents: BTreeSet::new(),
        };
        assert!(matches!(
            validate_public_message(&ctx, &msg),
            Err(IngestError::WritePolicyViolation { .. })
        ));

        members.insert(sub_hex.clone(), active_member(&sub_hex, GroupRole::Member));
        let ctx = PublicIngestContext {
            group_id: "g1",
            policy: &policy,
            members_v2: &members,
            join_seat_marker_agents: BTreeSet::new(),
        };
        validate_public_message(&ctx, &msg).unwrap();
    }

    #[test]
    fn ingest_admin_only_rider_provenance_needs_sub_agent_admin_role() {
        let daemon_kp = make_kp();
        let sub_kp = make_kp();
        let daemon_hex = hex::encode(daemon_kp.agent_id().as_bytes());
        let sub_hex = hex::encode(sub_kp.agent_id().as_bytes());
        let delegation = make_delegation(&sub_kp, &daemon_hex, &["g1"]);
        let msg = GroupPublicMessage::sign(
            "g1".into(),
            "state-hash-1".into(),
            1,
            &daemon_kp,
            None,
            GroupPublicMessageKind::Chat,
            "x".into(),
            1_000,
            None,
            None,
            Some(RiderProvenance {
                sub_agent_id: sub_hex.clone(),
                rider_token_id: 1,
                rider_token_hash: "ab".repeat(32),
                scope: "g1".into(),
                delegation,
            }),
        )
        .unwrap();
        let mut policy = open_policy();
        policy.write_access = GroupWriteAccess::AdminOnly;
        let mut members = BTreeMap::new();
        members.insert(
            daemon_hex.clone(),
            active_member(&daemon_hex, GroupRole::Owner),
        );
        members.insert(sub_hex.clone(), active_member(&sub_hex, GroupRole::Member));
        let ctx = PublicIngestContext {
            group_id: "g1",
            policy: &policy,
            members_v2: &members,
            join_seat_marker_agents: BTreeSet::new(),
        };
        assert!(matches!(
            validate_public_message(&ctx, &msg),
            Err(IngestError::WritePolicyViolation { .. })
        ));
    }

    #[test]
    fn ingest_rejects_unauthenticated_rider_provenance_forgery() {
        let daemon_kp = make_kp();
        let victim_kp = make_kp();
        let attacker_kp = make_kp();
        let daemon_hex = hex::encode(daemon_kp.agent_id().as_bytes());
        let victim_hex = hex::encode(victim_kp.agent_id().as_bytes());
        let mut members = BTreeMap::new();
        members.insert(
            daemon_hex.clone(),
            active_member(&daemon_hex, GroupRole::Member),
        );
        members.insert(
            victim_hex.clone(),
            active_member(&victim_hex, GroupRole::Admin),
        );
        let policy = open_policy();

        let attacker_delegation = make_delegation(&attacker_kp, &daemon_hex, &["g1"]);
        let forged = GroupPublicMessage::sign(
            "g1".into(),
            "state-hash-1".into(),
            1,
            &daemon_kp,
            None,
            GroupPublicMessageKind::Chat,
            "forged".into(),
            1_000,
            None,
            None,
            Some(RiderProvenance {
                sub_agent_id: victim_hex.clone(),
                rider_token_id: 1,
                rider_token_hash: "ab".repeat(32),
                scope: "g1".into(),
                delegation: attacker_delegation,
            }),
        )
        .unwrap();
        forged.verify_signature().unwrap();
        let ctx = PublicIngestContext {
            group_id: "g1",
            policy: &policy,
            members_v2: &members,
            join_seat_marker_agents: BTreeSet::new(),
        };
        assert!(matches!(
            validate_public_message(&ctx, &forged),
            Err(IngestError::InvalidSignature(_))
        ));

        let other_daemon = make_kp();
        let other_daemon_hex = hex::encode(other_daemon.agent_id().as_bytes());
        let cross_delegation = make_delegation(&victim_kp, &other_daemon_hex, &["g1"]);
        let forged = GroupPublicMessage::sign(
            "g1".into(),
            "state-hash-1".into(),
            1,
            &daemon_kp,
            None,
            GroupPublicMessageKind::Chat,
            "forged 2".into(),
            1_000,
            None,
            None,
            Some(RiderProvenance {
                sub_agent_id: victim_hex.clone(),
                rider_token_id: 1,
                rider_token_hash: "ab".repeat(32),
                scope: "g1".into(),
                delegation: cross_delegation,
            }),
        )
        .unwrap();
        assert!(matches!(
            validate_public_message(&ctx, &forged),
            Err(IngestError::InvalidSignature(_))
        ));

        let other_scope_delegation = make_delegation(&victim_kp, &daemon_hex, &["g-other"]);
        let forged = GroupPublicMessage::sign(
            "g1".into(),
            "state-hash-1".into(),
            1,
            &daemon_kp,
            None,
            GroupPublicMessageKind::Chat,
            "forged 3".into(),
            1_000,
            None,
            None,
            Some(RiderProvenance {
                sub_agent_id: victim_hex.clone(),
                rider_token_id: 1,
                rider_token_hash: "ab".repeat(32),
                scope: "g1".into(),
                delegation: other_scope_delegation,
            }),
        )
        .unwrap();
        assert!(matches!(
            validate_public_message(&ctx, &forged),
            Err(IngestError::InvalidSignature(_))
        ));

        let genuine = make_delegation(&victim_kp, &daemon_hex, &["g1"]);
        let legit = GroupPublicMessage::sign(
            "g1".into(),
            "state-hash-1".into(),
            1,
            &daemon_kp,
            None,
            GroupPublicMessageKind::Chat,
            "legit".into(),
            1_000,
            None,
            None,
            Some(RiderProvenance {
                sub_agent_id: victim_hex.clone(),
                rider_token_id: 1,
                rider_token_hash: "ab".repeat(32),
                scope: "g1".into(),
                delegation: genuine,
            }),
        )
        .unwrap();
        validate_public_message(&ctx, &legit).unwrap();
    }

    #[test]
    fn ingest_rejects_banned_author() {
        let kp = make_kp();
        let hex_id = hex::encode(kp.agent_id().as_bytes());
        let msg = build_signed_msg(&kp, "g1", "x", GroupPublicMessageKind::Chat);
        let policy = open_policy();
        let mut members = BTreeMap::new();
        members.insert(hex_id.clone(), banned_member(&hex_id));
        let ctx = PublicIngestContext {
            group_id: "g1",
            policy: &policy,
            members_v2: &members,
            join_seat_marker_agents: BTreeSet::new(),
        };
        assert!(matches!(
            validate_public_message(&ctx, &msg).unwrap_err(),
            IngestError::AuthorBanned
        ));
    }

    #[test]
    fn ingest_moderated_public_accepts_non_member() {
        let kp = make_kp();
        let msg = build_signed_msg(&kp, "g1", "x", GroupPublicMessageKind::Chat);
        let mut policy = open_policy();
        policy.write_access = GroupWriteAccess::ModeratedPublic;
        let members = BTreeMap::new();
        let ctx = PublicIngestContext {
            group_id: "g1",
            policy: &policy,
            members_v2: &members,
            join_seat_marker_agents: BTreeSet::new(),
        };
        validate_public_message(&ctx, &msg).unwrap();
    }

    #[test]
    fn ingest_moderated_public_rejects_banned() {
        let kp = make_kp();
        let hex_id = hex::encode(kp.agent_id().as_bytes());
        let msg = build_signed_msg(&kp, "g1", "x", GroupPublicMessageKind::Chat);
        let mut policy = open_policy();
        policy.write_access = GroupWriteAccess::ModeratedPublic;
        let mut members = BTreeMap::new();
        members.insert(hex_id.clone(), banned_member(&hex_id));
        let ctx = PublicIngestContext {
            group_id: "g1",
            policy: &policy,
            members_v2: &members,
            join_seat_marker_agents: BTreeSet::new(),
        };
        assert!(matches!(
            validate_public_message(&ctx, &msg).unwrap_err(),
            IngestError::AuthorBanned
        ));
    }

    #[test]
    fn ingest_admin_only_rejects_plain_member() {
        let kp = make_kp();
        let hex_id = hex::encode(kp.agent_id().as_bytes());
        let msg = build_signed_msg(&kp, "g1", "x", GroupPublicMessageKind::Announcement);
        let policy = announce_policy();
        let mut members = BTreeMap::new();
        members.insert(hex_id.clone(), active_member(&hex_id, GroupRole::Member));
        let ctx = PublicIngestContext {
            group_id: "g1",
            policy: &policy,
            members_v2: &members,
            join_seat_marker_agents: BTreeSet::new(),
        };
        assert!(matches!(
            validate_public_message(&ctx, &msg).unwrap_err(),
            IngestError::WritePolicyViolation { .. }
        ));
    }

    #[test]
    fn ingest_admin_only_accepts_admin() {
        let kp = make_kp();
        let hex_id = hex::encode(kp.agent_id().as_bytes());
        let msg = build_signed_msg(&kp, "g1", "x", GroupPublicMessageKind::Announcement);
        let policy = announce_policy();
        let mut members = BTreeMap::new();
        members.insert(hex_id.clone(), active_member(&hex_id, GroupRole::Admin));
        let ctx = PublicIngestContext {
            group_id: "g1",
            policy: &policy,
            members_v2: &members,
            join_seat_marker_agents: BTreeSet::new(),
        };
        validate_public_message(&ctx, &msg).unwrap();
    }

    #[test]
    fn ingest_admin_only_accepts_owner() {
        let kp = make_kp();
        let hex_id = hex::encode(kp.agent_id().as_bytes());
        let msg = build_signed_msg(&kp, "g1", "x", GroupPublicMessageKind::Announcement);
        let policy = announce_policy();
        let mut members = BTreeMap::new();
        members.insert(hex_id.clone(), active_member(&hex_id, GroupRole::Owner));
        let ctx = PublicIngestContext {
            group_id: "g1",
            policy: &policy,
            members_v2: &members,
            join_seat_marker_agents: BTreeSet::new(),
        };
        validate_public_message(&ctx, &msg).unwrap();
    }

    #[test]
    fn public_open_preset_shape_is_signed_public() {
        let p = GroupPolicyPreset::PublicOpen.to_policy();
        assert_eq!(p.confidentiality, GroupConfidentiality::SignedPublic);
        assert_eq!(p.discoverability, GroupDiscoverability::PublicDirectory);
        assert_eq!(p.admission, GroupAdmission::OpenJoin);
        assert_eq!(p.read_access, GroupReadAccess::Public);
        assert_eq!(p.write_access, GroupWriteAccess::MembersOnly);
    }

    #[test]
    fn public_announce_preset_is_admin_only_write() {
        let p = GroupPolicyPreset::PublicAnnounce.to_policy();
        assert_eq!(p.write_access, GroupWriteAccess::AdminOnly);
        assert_eq!(p.read_access, GroupReadAccess::Public);
    }

    #[test]
    fn v1_byte_identity_no_thread_fields() {
        let kp = make_kp();
        let msg = build_signed_msg(&kp, "g1", "hello", GroupPublicMessageKind::Chat);
        assert!(msg.thread_root.is_none());
        assert!(msg.thread_parent.is_none());
        let bytes = msg.signable_bytes();
        assert!(
            bytes.starts_with(PUBLIC_MESSAGE_DOMAIN),
            "non-threaded message must use v1 domain"
        );
        assert!(!bytes.starts_with(PUBLIC_MESSAGE_DOMAIN_V2));
    }

    #[test]
    fn threaded_message_uses_v2_domain() {
        let kp = make_kp();
        let fake_root = "a".repeat(64);
        let msg = GroupPublicMessage::sign(
            "g1".into(),
            "state-hash-1".into(),
            1,
            &kp,
            None,
            GroupPublicMessageKind::Chat,
            "reply".into(),
            2_000,
            Some(fake_root.clone()),
            Some(fake_root),
            None,
        )
        .unwrap();
        let bytes = msg.signable_bytes();
        assert!(
            bytes.starts_with(PUBLIC_MESSAGE_DOMAIN_V2),
            "threaded message must use v2 domain"
        );
        assert!(!bytes.starts_with(PUBLIC_MESSAGE_DOMAIN));
    }

    #[test]
    fn threaded_message_fails_v1_verification() {
        let kp = make_kp();
        let fake_root = "b".repeat(64);
        let mut msg = GroupPublicMessage::sign(
            "g1".into(),
            "state-hash-1".into(),
            1,
            &kp,
            None,
            GroupPublicMessageKind::Chat,
            "reply".into(),
            3_000,
            Some(fake_root.clone()),
            Some(fake_root),
            None,
        )
        .unwrap();
        msg.thread_root = None;
        msg.thread_parent = None;
        assert!(
            msg.verify_signature().is_err(),
            "stripping thread fields from a v2-signed message must fail"
        );
    }

    #[test]
    fn adding_thread_to_v1_message_fails() {
        let kp = make_kp();
        let mut msg = build_signed_msg(&kp, "g1", "original", GroupPublicMessageKind::Chat);
        msg.verify_signature().unwrap();
        msg.thread_root = Some("c".repeat(64));
        assert!(
            msg.verify_signature().is_err(),
            "injecting thread_root into v1-signed message must fail"
        );
    }

    #[test]
    fn clearing_thread_from_v2_message_fails() {
        let kp = make_kp();
        let fake_root = "d".repeat(64);
        let mut msg = GroupPublicMessage::sign(
            "g1".into(),
            "state-hash-1".into(),
            1,
            &kp,
            None,
            GroupPublicMessageKind::Chat,
            "post".into(),
            4_000,
            Some(fake_root.clone()),
            Some(fake_root),
            None,
        )
        .unwrap();
        msg.verify_signature().unwrap();
        msg.thread_root = None;
        msg.thread_parent = None;
        assert!(
            msg.verify_signature().is_err(),
            "stripping thread fields from v2-signed message must fail"
        );
    }

    #[test]
    fn msg_id_is_deterministic() {
        let kp = make_kp();
        let msg = build_signed_msg(&kp, "g1", "hello", GroupPublicMessageKind::Chat);
        assert_eq!(msg.msg_id(), msg.msg_id(), "msg_id must be deterministic");
    }

    #[test]
    fn msg_id_differs_on_different_body() {
        let kp = make_kp();
        let msg1 = build_signed_msg(&kp, "g1", "hello", GroupPublicMessageKind::Chat);
        let msg2 = build_signed_msg(&kp, "g1", "world", GroupPublicMessageKind::Chat);
        assert_ne!(msg1.msg_id(), msg2.msg_id());
    }

    #[test]
    fn msg_id_format() {
        let kp = make_kp();
        let msg = build_signed_msg(&kp, "g1", "test", GroupPublicMessageKind::Chat);
        let id = msg.msg_id();
        assert_eq!(id.len(), 64);
        assert!(id
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_uppercase()));
    }

    #[test]
    fn ingest_rejects_bad_thread_hex() {
        let kp = make_kp();
        let hex_id = hex::encode(kp.agent_id().as_bytes());
        let mut msg = build_signed_msg(&kp, "g1", "x", GroupPublicMessageKind::Chat);
        msg.thread_root = Some("not-hex".to_string());
        let policy = open_policy();
        let mut members = BTreeMap::new();
        members.insert(hex_id.clone(), active_member(&hex_id, GroupRole::Member));
        let ctx = PublicIngestContext {
            group_id: "g1",
            policy: &policy,
            members_v2: &members,
            join_seat_marker_agents: BTreeSet::new(),
        };
        assert!(matches!(
            validate_public_message(&ctx, &msg).unwrap_err(),
            IngestError::InvalidThreadField { .. }
        ));
    }

    #[test]
    fn ingest_rejects_parent_without_root() {
        let kp = make_kp();
        let hex_id = hex::encode(kp.agent_id().as_bytes());
        let fake_root = "e".repeat(64);
        let mut msg = GroupPublicMessage::sign(
            "g1".into(),
            "state-hash-1".into(),
            1,
            &kp,
            None,
            GroupPublicMessageKind::Chat,
            "reply".into(),
            5_000,
            Some(fake_root.clone()),
            Some(fake_root),
            None,
        )
        .unwrap();
        msg.thread_root = None;
        let policy = open_policy();
        let mut members = BTreeMap::new();
        members.insert(hex_id.clone(), active_member(&hex_id, GroupRole::Member));
        let ctx = PublicIngestContext {
            group_id: "g1",
            policy: &policy,
            members_v2: &members,
            join_seat_marker_agents: BTreeSet::new(),
        };
        assert!(matches!(
            validate_public_message(&ctx, &msg).unwrap_err(),
            IngestError::ThreadParentWithoutRoot
        ));
    }

    #[test]
    fn ingest_accepts_orphan_parent() {
        let kp = make_kp();
        let hex_id = hex::encode(kp.agent_id().as_bytes());
        let fake_root = "f".repeat(64);
        let fake_parent = "1".repeat(64);
        let msg = GroupPublicMessage::sign(
            "g1".into(),
            "state-hash-1".into(),
            1,
            &kp,
            None,
            GroupPublicMessageKind::Chat,
            "orphaned reply".into(),
            6_000,
            Some(fake_root),
            Some(fake_parent),
            None,
        )
        .unwrap();
        let policy = open_policy();
        let mut members = BTreeMap::new();
        members.insert(hex_id.clone(), active_member(&hex_id, GroupRole::Member));
        let ctx = PublicIngestContext {
            group_id: "g1",
            policy: &policy,
            members_v2: &members,
            join_seat_marker_agents: BTreeSet::new(),
        };
        validate_public_message(&ctx, &msg).unwrap();
    }

    #[test]
    fn ingest_rejects_self_reference() {
        let kp = make_kp();
        let hex_id = hex::encode(kp.agent_id().as_bytes());
        let base = build_signed_msg(&kp, "g1", "base", GroupPublicMessageKind::Chat);
        let base_id = base.msg_id();
        let mut msg = GroupPublicMessage::sign(
            "g1".into(),
            "state-hash-1".into(),
            1,
            &kp,
            None,
            GroupPublicMessageKind::Chat,
            "self ref".into(),
            7_000,
            Some(base_id.clone()),
            None,
            None,
        )
        .unwrap();
        let own_id = msg.msg_id();
        msg.thread_root = Some(own_id);
        let policy = open_policy();
        let mut members = BTreeMap::new();
        members.insert(hex_id.clone(), active_member(&hex_id, GroupRole::Member));
        let ctx = PublicIngestContext {
            group_id: "g1",
            policy: &policy,
            members_v2: &members,
            join_seat_marker_agents: BTreeSet::new(),
        };
        assert!(matches!(
            validate_public_message(&ctx, &msg).unwrap_err(),
            IngestError::InvalidSignature(_)
        ));
    }

    #[test]
    fn attribution_fields_preserve_v1_byte_identity() {
        // WHY: absent mentions/delegation_digest must sign EXACTLY the
        // pre-0040 v1 bytes, or every legacy message would need re-signing
        // and old peers would reject new v1-shaped traffic. The expected
        // bytes are hand-rolled from the documented v1 layout — a genuine
        // pin, not a restatement of the implementation.
        let kp = make_kp();
        let msg = build_signed_msg(&kp, "g1", "hello", GroupPublicMessageKind::Chat);
        assert!(
            msg.mentions.is_empty() && msg.delegation_digest.is_none(),
            "plain sign() produces no attribution"
        );
        let bytes = msg.signable_bytes();
        assert!(bytes.starts_with(PUBLIC_MESSAGE_DOMAIN));

        let mut expected = Vec::new();
        expected.extend_from_slice(PUBLIC_MESSAGE_DOMAIN);
        let lp = |v: &mut Vec<u8>, field: &str| {
            v.extend_from_slice(&(field.len() as u32).to_le_bytes());
            v.extend_from_slice(field.as_bytes());
        };
        lp(&mut expected, "g1");
        lp(&mut expected, "state-hash-1");
        expected.extend_from_slice(&1u64.to_le_bytes());
        lp(&mut expected, &msg.author_agent_id);
        lp(&mut expected, &msg.author_public_key);
        lp(&mut expected, "");
        let kind_bytes = bincode::serialize(&msg.kind).unwrap();
        expected.extend_from_slice(&(kind_bytes.len() as u32).to_le_bytes());
        expected.extend_from_slice(&kind_bytes);
        lp(&mut expected, "hello");
        expected.extend_from_slice(&1_000u64.to_le_bytes());

        assert_eq!(
            hex::encode(&bytes),
            hex::encode(&expected),
            "unattributed v1 message must be byte-identical to the pre-0040 layout"
        );
    }

    #[test]
    fn threaded_message_still_uses_v2_domain_without_attribution() {
        let kp = make_kp();
        let root = "a".repeat(64);
        let msg = GroupPublicMessage::sign(
            "g1".into(),
            "state-hash-1".into(),
            1,
            &kp,
            None,
            GroupPublicMessageKind::Chat,
            "reply".into(),
            1_000,
            Some(root.clone()),
            Some(root),
            None,
        )
        .unwrap();
        assert!(msg.signable_bytes().starts_with(PUBLIC_MESSAGE_DOMAIN_V2));
    }

    #[test]
    fn mentions_and_digest_select_v3_domain_and_verify() {
        let kp = make_kp();
        let mentioned = make_kp();
        let mention_hex = hex::encode(mentioned.agent_id().as_bytes());
        let msg = GroupPublicMessage::sign_with_attribution(
            "g1".into(),
            "state-hash-1".into(),
            1,
            &kp,
            None,
            GroupPublicMessageKind::Chat,
            "you up?".into(),
            1_000,
            None,
            None,
            vec![mention_hex.clone()],
            Some("f".repeat(64)),
            None,
        )
        .unwrap();
        assert!(msg.signable_bytes().starts_with(PUBLIC_MESSAGE_DOMAIN_V3));
        assert!(msg.verify_signature().is_ok());

        let mut stripped = msg.clone();
        stripped.mentions = Vec::new();
        stripped.delegation_digest = None;
        assert!(
            stripped.verify_signature().is_err(),
            "an attributed message cannot be downgraded to unattributed bytes"
        );

        let mut tampered = msg.clone();
        tampered.mentions = vec![hex::encode([9u8; 32])];
        assert!(tampered.verify_signature().is_err());
        let _ = mention_hex;
    }

    #[test]
    fn bad_mention_and_digest_shapes_are_rejected_before_crypto() {
        let kp = make_kp();
        let mut msg = build_signed_msg(&kp, "g1", "hi", GroupPublicMessageKind::Chat);
        msg.mentions = vec!["not-hex".into()];
        let ctx = PublicIngestContext {
            group_id: "g1",
            policy: &open_policy(),
            members_v2: &BTreeMap::new(),
            join_seat_marker_agents: BTreeSet::new(),
        };
        assert!(matches!(
            validate_public_message(&ctx, &msg),
            Err(IngestError::InvalidThreadField {
                field: "mentions",
                ..
            })
        ));

        let mut msg2 = build_signed_msg(&kp, "g1", "hi", GroupPublicMessageKind::Chat);
        msg2.delegation_digest = Some("ZZ".into());
        assert!(matches!(
            validate_public_message(&ctx, &msg2),
            Err(IngestError::InvalidThreadField {
                field: "delegation_digest",
                ..
            })
        ));
    }

    #[test]
    fn delegation_kind_body_must_be_valid_envelope() {
        let delegator = make_kp();
        let delegate = make_kp();
        let members = BTreeMap::from([(
            hex::encode(delegator.agent_id().as_bytes()),
            active_member(
                &hex::encode(delegator.agent_id().as_bytes()),
                GroupRole::Member,
            ),
        )]);
        let ctx = PublicIngestContext {
            group_id: "g1",
            policy: &open_policy(),
            members_v2: &members,
            join_seat_marker_agents: BTreeSet::new(),
        };

        let sd = crate::delegation::sign_delegation(
            &delegator,
            &crate::delegation::Delegation {
                delegation_id: [1; 16],
                issued_at_ms: 1_000,
                task_ref: Some([9; 32]),
                from_agent: delegator.agent_id(),
                to_agent: delegate.agent_id(),
                authority_scope: crate::delegation::AuthorityScope::SendAs,
                verbs: vec![crate::delegation::DelegationVerb::SendPublicMessage],
                expiry_ms: 60_000,
                parent_delegation: None,
                depth: 1,
                group_id: "g1".into(),
            },
        )
        .unwrap();
        let carrier = GroupPublicMessage::sign(
            "g1".into(),
            "state-hash-1".into(),
            1,
            &delegator,
            None,
            GroupPublicMessageKind::Delegation,
            serde_json::to_string(&sd).unwrap(),
            1_000,
            None,
            None,
            None,
        )
        .unwrap();
        assert!(validate_public_message(&ctx, &carrier).is_ok());

        let mut bad = sd.clone();
        bad.delegation.expiry_ms = 90_000;
        let rej = GroupPublicMessage::sign(
            "g1".into(),
            "state-hash-1".into(),
            1,
            &delegator,
            None,
            GroupPublicMessageKind::Delegation,
            serde_json::to_string(&bad).unwrap(),
            1_000,
            None,
            None,
            None,
        )
        .unwrap();
        assert!(matches!(
            validate_public_message(&ctx, &rej),
            Err(IngestError::InvalidDelegationEnvelope(_))
        ));

        let mut other = sd;
        other.delegation.group_id = "g2".into();
        let rej2 = GroupPublicMessage::sign(
            "g1".into(),
            "state-hash-1".into(),
            1,
            &delegator,
            None,
            GroupPublicMessageKind::Delegation,
            serde_json::to_string(&other).unwrap(),
            1_000,
            None,
            None,
            None,
        )
        .unwrap();
        assert!(matches!(
            validate_public_message(&ctx, &rej2),
            Err(IngestError::InvalidDelegationEnvelope(_))
        ));
    }

    #[test]
    fn rider_delegation_v2_roundtrip_and_provenance_verify() {
        use base64::Engine as _;
        let owner = crate::identity::UserKeypair::generate().unwrap();
        let sub = AgentKeypair::generate().unwrap();
        let daemon = AgentKeypair::generate().unwrap();
        let sub_hex = hex::encode(sub.agent_id().as_bytes());
        let daemon_hex = hex::encode(daemon.agent_id().as_bytes());
        let cert = crate::identity::AgentCertificate::issue(&owner, &sub).unwrap();
        let cert_b64 =
            base64::engine::general_purpose::STANDARD.encode(cert.to_storage_bytes().unwrap());

        let groups = vec!["g-harness".to_string()];
        let token_scopes = vec!["inbox:read".to_string(), "dm:send".to_string()];
        let now = crate::dm::now_unix_ms() / 1_000;
        let not_after = now + 3_600;
        let (payload_b64, sig) = sign_rider_delegation_v2(
            &sub,
            &daemon_hex,
            &groups,
            &token_scopes,
            42,
            7,
            3,
            not_after,
        )
        .unwrap();
        let payload = base64::engine::general_purpose::STANDARD
            .decode(&payload_b64)
            .unwrap();
        let claim = parse_rider_delegation_v2(&payload).unwrap();
        assert_eq!(claim.sub_agent_id, sub_hex);
        assert_eq!(claim.daemon_agent_id, daemon_hex);
        assert_eq!(claim.groups, groups);
        assert_eq!(claim.token_scopes, token_scopes);
        assert_eq!(claim.family_id, 42);
        assert_eq!(claim.prev_token_id, 7);
        assert_eq!(claim.refresh_seq, 3);
        assert_eq!(claim.not_after, not_after);

        // Trailing bytes are rejected.
        let mut padded = payload.clone();
        padded.push(0);
        assert!(parse_rider_delegation_v2(&padded).is_none());

        // A v3 store proof restates the v2 claim and is not provenance.
        let stores = vec![RiderStoreClaim {
            group: "g-harness".to_string(),
            store: "canvas".to_string(),
            write: true,
        }];
        let v3 = x0x_identity::rider::rider_delegation_v3_bytes(
            &sub_hex,
            &daemon_hex,
            &groups,
            &token_scopes,
            &stores,
            42,
            7,
            3,
            not_after,
        );
        let proof = parse_rider_delegation_v3(&v3).unwrap();
        assert_eq!(proof.base, claim);
        assert_eq!(proof.stores, stores);
        assert!(parse_rider_delegation_any(&v3).is_none());
        assert!(parse_rider_delegation_v3(&payload).is_none());
        let mut bad_access = v3.clone();
        *bad_access.last_mut().unwrap() = 2;
        assert!(parse_rider_delegation_v3(&bad_access).is_none());
        let mut padded_v3 = v3;
        padded_v3.push(0);
        assert!(parse_rider_delegation_v3(&padded_v3).is_none());

        // `verify_rider_provenance` transparently accepts v2 delegations.
        let prov = RiderProvenance {
            sub_agent_id: sub_hex.clone(),
            rider_token_id: 7,
            rider_token_hash: "aa".repeat(32),
            scope: "g-harness".to_string(),
            delegation: RiderDelegation {
                cert_b64,
                payload_b64,
                signature: sig,
            },
        };
        let verified = verify_rider_provenance(&prov, &daemon_hex, "g-harness", false, now)
            .expect("v2 provenance must verify");
        assert_eq!(verified, sub_hex);
        assert!(verify_rider_provenance(&prov, &daemon_hex, "other-group", false, now).is_err());
    }
}
