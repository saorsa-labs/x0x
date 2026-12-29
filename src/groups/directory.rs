//! Discoverable group cards (Phase C + Phase D.3).
//!
//! A [`GroupCard`] is the public projection of a group's committed state —
//! the information a non-member needs to decide whether to request access.
//!
//! Phase D.3: cards carry an **authority signature** over canonical card
//! bytes and a `state_hash` tying them to the current signed state commit.
//! Relays may re-publish exact signed card blobs but cannot mint new
//! revisions unless they are group-state authorities. Receivers drop cards
//! whose signature fails or whose revision is stale, and a cached card is
//! replaced only by its own authority ([`GroupCard::replacement_verdict`]).

use crate::groups::policy::{GroupAdmission, GroupPolicySummary};
use crate::groups::state_commit::{ApplyError, CARD_SIGNATURE_DOMAIN, DEFAULT_CARD_TTL_SECS};
use crate::identity::{AgentId, AgentKeypair};
use crate::revocation::RevocationSet;
use ant_quic::crypto::raw_public_keys::pqc::{
    sign_with_ml_dsa, verify_with_ml_dsa, MlDsaSignature,
};
use ant_quic::MlDsaPublicKey;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Largest revision step a card may take over the live cached card it
/// replaces.
///
/// A group's state chain advances by one revision for each sealed commit,
/// and a live cached card is at most one card TTL old (24 h). 2^20 commits
/// in one TTL is about 12 commits per second for a full day, which is far
/// above real use. A larger step does not come from a live state chain.
pub const MAX_CARD_REVISION_STEP: u64 = 1 << 20;

/// Domain-separation prefix for [`CardDelegation`] canonical bytes.
pub const CARD_DELEGATION_DOMAIN: &[u8] = b"x0x.group.card-delegation.v1\0";

/// Current wire version of [`CardDelegation`].
pub const CARD_DELEGATION_VERSION: u8 = 1;

/// Default validity window for an owner-signed [`CardDelegation`] (7 days).
pub const DEFAULT_DELEGATION_VALIDITY_MS: u64 = 7 * 24 * 60 * 60 * 1_000;

/// Receiver-enforced maximum validity window for a [`CardDelegation`] (30 days).
pub const MAX_DELEGATION_VALIDITY_MS: u64 = 30 * 24 * 60 * 60 * 1_000;

/// Maximum tolerated future clock skew on [`CardDelegation::issued_at`] (15 min).
pub const MAX_CLOCK_SKEW_MS: u64 = 15 * 60 * 1_000;

/// Maximum permitted card TTL on admission (24 hours).
pub const MAX_CARD_TTL_MS: u64 = 24 * 60 * 60 * 1_000;

/// Maximum tolerated future clock skew on [`GroupCard::issued_at`] (15 min).
pub const MAX_CARD_CLOCK_SKEW_MS: u64 = MAX_CLOCK_SKEW_MS;

/// Entry TTL in [`DelegationFloorRegister`] (>= [`MAX_DELEGATION_VALIDITY_MS`]).
pub const FLOOR_REGISTER_TTL_MS: u64 = MAX_DELEGATION_VALIDITY_MS + MAX_CLOCK_SKEW_MS;

/// Default global cap on unpinned entries in [`DelegationFloorRegister`].
pub const DEFAULT_FLOOR_REGISTER_UNPINNED_CAP: usize = 4_096;

/// Default per-owner cap on unpinned entries in [`DelegationFloorRegister`].
pub const DEFAULT_FLOOR_REGISTER_PER_OWNER_CAP: usize = 16;

const RAW_ID_BYTES: usize = 32;
const ML_DSA_65_PUBLIC_KEY_BYTES: usize = 1_952;
const ML_DSA_65_SIGNATURE_BYTES: usize = 3_309;

/// Why a card cannot take the place of the live cached card for its group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardRefusal {
    /// The card uses the reserved top revision (`u64::MAX`), which no state
    /// chain reaches.
    RevisionCeiling,
    /// The card advances the revision by more than
    /// [`MAX_CARD_REVISION_STEP`] over the cached card.
    RevisionStep,
    /// The card is not signed by an authority of the cached card.
    Authority,
    /// The card's delegation proof was missing or failed verification when a
    /// valid delegation was required to admit the card.
    Delegation,
    /// The card had already expired when it arrived.
    Expired,
    /// The card timestamps are malformed, too far in the future, or exceed [`MAX_CARD_TTL_MS`].
    InvalidTimestamp,
}

impl CardRefusal {
    /// Stable short name for logs and counters.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RevisionCeiling => "revision_ceiling",
            Self::RevisionStep => "revision_step",
            Self::Authority => "authority",
            Self::Delegation => "delegation",
            Self::Expired => "expired",
            Self::InvalidTimestamp => "invalid_timestamp",
        }
    }
}

/// Validate a card's `(issued_at, expires_at)` against `now_ms` before
/// running ML-DSA-65 signature verification.
pub fn validate_card_timestamps(
    issued_at: u64,
    expires_at: u64,
    now_ms: u64,
) -> Result<(), CardRefusal> {
    if expires_at == 0 || expires_at <= issued_at {
        return Err(CardRefusal::InvalidTimestamp);
    }
    if expires_at.saturating_add(MAX_CARD_CLOCK_SKEW_MS) <= now_ms {
        return Err(CardRefusal::Expired);
    }
    if issued_at > now_ms.saturating_add(MAX_CARD_CLOCK_SKEW_MS) {
        return Err(CardRefusal::InvalidTimestamp);
    }
    if expires_at
        > now_ms
            .saturating_add(MAX_CARD_TTL_MS)
            .saturating_add(MAX_CARD_CLOCK_SKEW_MS)
    {
        return Err(CardRefusal::InvalidTimestamp);
    }
    Ok(())
}

/// Verify that `card.creation_nonce` proves `card.group_id` derives from
/// `(card.owner_agent_id, card.created_at, nonce)`.
#[must_use]
pub fn verify_creation_nonce(card: &GroupCard) -> bool {
    let Some(nonce) = card.creation_nonce.as_deref() else {
        return false;
    };
    if nonce.is_empty() || card.owner_agent_id.is_empty() {
        return false;
    }
    crate::groups::state_commit::GroupGenesis::derive_group_id(
        &card.owner_agent_id,
        card.created_at,
        nonce,
    )
    .eq_ignore_ascii_case(&card.group_id)
}

/// Specific reason a [`CardDelegation`] failed verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DelegationFailure {
    /// Structural, binding, policy-axis, time-sanity, revocation, or signature failure.
    Invalid,
    /// `now_ms >= expires_at`.
    Expired,
    /// `granted_at_revision < effective_floor`.
    Floored,
}

impl DelegationFailure {
    /// Wire `detail` string for HTTP 409 responses.
    #[must_use]
    pub fn as_detail(self) -> &'static str {
        match self {
            Self::Invalid => "delegation_invalid",
            Self::Expired => "delegation_expired",
            Self::Floored => "delegation_floored",
        }
    }
}

/// Result of a comparison between a card and the live cached card for the
/// same group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardReplacement {
    /// The card can take the place of the cached card (or remove it, for a
    /// withdrawal). This is also the result when no card is cached.
    Replace,
    /// The card comes from an authority of the cached card but is not newer.
    Stale,
    /// The card is refused.
    Refused(CardRefusal),
}

/// Local trust provenance recorded alongside each cached [`GroupCard`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CachedCardTrust {
    OwnerSigned,
    Delegated {
        delegate: String,
        granted_at_revision: u64,
        expires_at: u64,
    },
    Unproven,
    Unsigned,
}

impl CachedCardTrust {
    /// Infer baseline trust for a cached card whose delegation provenance was
    /// not recorded. Never infers [`Self::Delegated`].
    #[must_use]
    pub fn inferred_without_delegation(card: &GroupCard) -> Self {
        if !card.is_signed() {
            Self::Unsigned
        } else if !card.owner_agent_id.is_empty()
            && card
                .authority_agent_id
                .eq_ignore_ascii_case(&card.owner_agent_id)
        {
            Self::OwnerSigned
        } else {
            Self::Unproven
        }
    }
}

/// Full outcome of evaluating an incoming card against cache, revocations,
/// and the persistent delegation floor register.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardVerdict {
    pub replacement: CardReplacement,
    pub admitted_trust: Option<CachedCardTrust>,
    pub delegation_failure: Option<DelegationFailure>,
}

impl CardVerdict {
    fn replace(trust: CachedCardTrust) -> Self {
        Self {
            replacement: CardReplacement::Replace,
            admitted_trust: Some(trust),
            delegation_failure: None,
        }
    }

    fn replace_without_trust() -> Self {
        Self {
            replacement: CardReplacement::Replace,
            admitted_trust: None,
            delegation_failure: None,
        }
    }

    fn stale() -> Self {
        Self {
            replacement: CardReplacement::Stale,
            admitted_trust: None,
            delegation_failure: None,
        }
    }

    pub(crate) fn refused(
        refusal: CardRefusal,
        delegation_failure: Option<DelegationFailure>,
    ) -> Self {
        Self {
            replacement: CardReplacement::Refused(refusal),
            admitted_trust: None,
            delegation_failure,
        }
    }

    /// Map a refusal verdict to the HTTP 409 `detail` string.
    #[must_use]
    pub fn conflict_detail(&self) -> &'static str {
        match self.replacement {
            CardReplacement::Refused(CardRefusal::Delegation) => self
                .delegation_failure
                .map(DelegationFailure::as_detail)
                .unwrap_or("delegation_invalid"),
            CardReplacement::Refused(CardRefusal::Expired) => "card_expired",
            CardReplacement::Refused(CardRefusal::InvalidTimestamp) => "card_invalid_timestamp",
            CardReplacement::Refused(CardRefusal::RevisionStep) => "revision_step",
            CardReplacement::Refused(CardRefusal::RevisionCeiling) => "revision_ceiling",
            CardReplacement::Refused(CardRefusal::Authority)
            | CardReplacement::Replace
            | CardReplacement::Stale => "authority_unknown",
        }
    }
}

/// Context passed into [`CardDelegation::verify`].
#[derive(Debug, Clone, Copy, Default)]
pub struct DelegationContext<'a> {
    pub cached_card: Option<&'a GroupCard>,
    pub cached_trust: Option<&'a CachedCardTrust>,
    /// Optional stub genesis owner for defence-in-depth binding in step 4.
    pub stub_genesis_owner: Option<&'a str>,
}

/// Owner-signed proof that `delegate_agent_id` is a card authority for
/// `group_id`. Self-contained: carries the owner public key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardDelegation {
    #[serde(default)]
    pub version: u8,
    #[serde(default)]
    pub group_id: String,
    #[serde(default)]
    pub owner_agent_id: String,
    #[serde(default)]
    pub owner_public_key: String,
    #[serde(default)]
    pub delegate_agent_id: String,
    #[serde(default)]
    pub granted_at_revision: u64,
    #[serde(default)]
    pub issued_at: u64,
    #[serde(default)]
    pub expires_at: u64,
    #[serde(default)]
    pub signature: String,
}

struct CanonicalDelegationFields<'a> {
    version: u8,
    group_raw: &'a [u8],
    owner_raw: &'a [u8],
    owner_pk_raw: &'a [u8],
    delegate_raw: &'a [u8],
    granted_at_revision: u64,
    issued_at: u64,
    expires_at: u64,
}

impl CardDelegation {
    fn encode_canonical_raw(fields: &CanonicalDelegationFields<'_>) -> Vec<u8> {
        let mut buf = Vec::with_capacity(
            CARD_DELEGATION_DOMAIN.len()
                + 1
                + 4 * 4
                + fields.group_raw.len()
                + fields.owner_raw.len()
                + fields.owner_pk_raw.len()
                + fields.delegate_raw.len()
                + 24,
        );
        buf.extend_from_slice(CARD_DELEGATION_DOMAIN);
        buf.push(fields.version);
        push_len_prefixed(&mut buf, fields.group_raw);
        push_len_prefixed(&mut buf, fields.owner_raw);
        push_len_prefixed(&mut buf, fields.owner_pk_raw);
        push_len_prefixed(&mut buf, fields.delegate_raw);
        buf.extend_from_slice(&fields.granted_at_revision.to_le_bytes());
        buf.extend_from_slice(&fields.issued_at.to_le_bytes());
        buf.extend_from_slice(&fields.expires_at.to_le_bytes());
        buf
    }

    /// Canonical domain-separated bytes signed by the owner agent key.
    /// Rejects non-v1 versions and non-lowercase or wrong-width hex fields.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, DelegationFailure> {
        if self.version != CARD_DELEGATION_VERSION {
            return Err(DelegationFailure::Invalid);
        }
        let group_raw = decode_lowercase_hex_exact(&self.group_id, RAW_ID_BYTES)
            .ok_or(DelegationFailure::Invalid)?;
        let owner_raw = decode_lowercase_hex_exact(&self.owner_agent_id, RAW_ID_BYTES)
            .ok_or(DelegationFailure::Invalid)?;
        let owner_pk_raw =
            decode_lowercase_hex_exact(&self.owner_public_key, ML_DSA_65_PUBLIC_KEY_BYTES)
                .ok_or(DelegationFailure::Invalid)?;
        let delegate_raw = decode_lowercase_hex_exact(&self.delegate_agent_id, RAW_ID_BYTES)
            .ok_or(DelegationFailure::Invalid)?;
        Ok(Self::encode_canonical_raw(&CanonicalDelegationFields {
            version: self.version,
            group_raw: &group_raw,
            owner_raw: &owner_raw,
            owner_pk_raw: &owner_pk_raw,
            delegate_raw: &delegate_raw,
            granted_at_revision: self.granted_at_revision,
            issued_at: self.issued_at,
            expires_at: self.expires_at,
        }))
    }

    /// Mint a new owner-signed [`CardDelegation`] for `delegate_agent_id`.
    pub fn mint(
        owner_kp: &AgentKeypair,
        group_id: &str,
        delegate_agent_id: &str,
        granted_at_revision: u64,
        issued_at: u64,
        validity_ms: u64,
    ) -> Result<Self, ApplyError> {
        let group_norm = group_id.to_ascii_lowercase();
        let delegate_norm = delegate_agent_id.to_ascii_lowercase();
        let owner_agent_id = hex::encode(owner_kp.agent_id().as_bytes());
        let owner_public_key = hex::encode(owner_kp.public_key().as_bytes());

        let group_raw = decode_lowercase_hex_exact(&group_norm, RAW_ID_BYTES)
            .ok_or_else(|| ApplyError::InvalidSignature("bad delegation group_id hex".into()))?;
        let owner_raw = decode_lowercase_hex_exact(&owner_agent_id, RAW_ID_BYTES)
            .ok_or_else(|| ApplyError::InvalidSignature("bad delegation owner_agent_id".into()))?;
        let owner_pk_raw =
            decode_lowercase_hex_exact(&owner_public_key, ML_DSA_65_PUBLIC_KEY_BYTES).ok_or_else(
                || ApplyError::InvalidSignature("bad delegation owner_public_key".into()),
            )?;
        let delegate_raw =
            decode_lowercase_hex_exact(&delegate_norm, RAW_ID_BYTES).ok_or_else(|| {
                ApplyError::InvalidSignature("bad delegation delegate_agent_id hex".into())
            })?;

        if delegate_norm == owner_agent_id {
            return Err(ApplyError::InvalidSignature(
                "owner cannot delegate to self".into(),
            ));
        }
        if granted_at_revision == u64::MAX {
            return Err(ApplyError::InvalidSignature(
                "granted_at_revision cannot be u64::MAX".into(),
            ));
        }
        if validity_ms == 0 || validity_ms > MAX_DELEGATION_VALIDITY_MS {
            return Err(ApplyError::InvalidSignature(
                "delegation validity out of range".into(),
            ));
        }
        let expires_at = issued_at.saturating_add(validity_ms);
        if expires_at <= issued_at {
            return Err(ApplyError::InvalidSignature(
                "delegation expires_at overflow".into(),
            ));
        }

        let canonical = Self::encode_canonical_raw(&CanonicalDelegationFields {
            version: CARD_DELEGATION_VERSION,
            group_raw: &group_raw,
            owner_raw: &owner_raw,
            owner_pk_raw: &owner_pk_raw,
            delegate_raw: &delegate_raw,
            granted_at_revision,
            issued_at,
            expires_at,
        });
        let sig = sign_with_ml_dsa(owner_kp.secret_key(), &canonical)
            .map_err(|e| ApplyError::InvalidSignature(format!("delegation sign: {e:?}")))?;

        Ok(Self {
            version: CARD_DELEGATION_VERSION,
            group_id: group_norm,
            owner_agent_id,
            owner_public_key,
            delegate_agent_id: delegate_norm,
            granted_at_revision,
            issued_at,
            expires_at,
            signature: hex::encode(sig.as_bytes()),
        })
    }

    /// Verify this delegation against `card`, `context`, `now_ms`,
    /// `revocations`, and `floors` following the design §4.2 check order
    /// (all cheap structural, binding, axis, time, floor, and revocation
    /// checks strictly precede ML-DSA-65 verification).
    pub fn verify(
        &self,
        card: &GroupCard,
        context: &DelegationContext<'_>,
        now_ms: u64,
        revocations: &RevocationSet,
        floors: &DelegationFloorRegister,
    ) -> Result<(), DelegationFailure> {
        if self.version != CARD_DELEGATION_VERSION {
            return Err(DelegationFailure::Invalid);
        }
        let group_raw = decode_lowercase_hex_exact(&self.group_id, RAW_ID_BYTES)
            .ok_or(DelegationFailure::Invalid)?;
        let owner_raw = decode_lowercase_hex_exact(&self.owner_agent_id, RAW_ID_BYTES)
            .ok_or(DelegationFailure::Invalid)?;
        let owner_pk_raw =
            decode_lowercase_hex_exact(&self.owner_public_key, ML_DSA_65_PUBLIC_KEY_BYTES)
                .ok_or(DelegationFailure::Invalid)?;
        let delegate_raw = decode_lowercase_hex_exact(&self.delegate_agent_id, RAW_ID_BYTES)
            .ok_or(DelegationFailure::Invalid)?;
        let sig_raw = decode_lowercase_hex_exact(&self.signature, ML_DSA_65_SIGNATURE_BYTES)
            .ok_or(DelegationFailure::Invalid)?;

        if self.delegate_agent_id == self.owner_agent_id {
            return Err(DelegationFailure::Invalid);
        }

        if !self.group_id.eq_ignore_ascii_case(&card.group_id)
            || !self
                .owner_agent_id
                .eq_ignore_ascii_case(&card.owner_agent_id)
            || !self
                .delegate_agent_id
                .eq_ignore_ascii_case(&card.authority_agent_id)
        {
            return Err(DelegationFailure::Invalid);
        }

        if let Some(cached) = context.cached_card {
            if cached.owner_agent_id.is_empty()
                || !self
                    .owner_agent_id
                    .eq_ignore_ascii_case(&cached.owner_agent_id)
            {
                return Err(DelegationFailure::Invalid);
            }
        }
        if let Some(stub_owner) = context.stub_genesis_owner {
            if stub_owner.is_empty() || !self.owner_agent_id.eq_ignore_ascii_case(stub_owner) {
                return Err(DelegationFailure::Invalid);
            }
        }

        if matches!(
            card.policy_summary.admission,
            GroupAdmission::OwnerCertified(_) | GroupAdmission::Unknown
        ) || context.cached_card.is_some_and(|cached| {
            cached.is_signed()
                && matches!(
                    cached.policy_summary.admission,
                    GroupAdmission::OwnerCertified(_)
                )
        }) {
            return Err(DelegationFailure::Invalid);
        }

        if self.expires_at <= self.issued_at {
            return Err(DelegationFailure::Invalid);
        }
        if self.issued_at > now_ms.saturating_add(MAX_CLOCK_SKEW_MS) {
            return Err(DelegationFailure::Invalid);
        }
        if now_ms >= self.expires_at {
            return Err(DelegationFailure::Expired);
        }
        if self.expires_at > now_ms.saturating_add(MAX_DELEGATION_VALIDITY_MS) {
            return Err(DelegationFailure::Invalid);
        }
        if self.expires_at.saturating_sub(self.issued_at) > MAX_DELEGATION_VALIDITY_MS {
            return Err(DelegationFailure::Invalid);
        }

        if self.granted_at_revision == u64::MAX || card.revision < self.granted_at_revision {
            return Err(DelegationFailure::Invalid);
        }

        let register_floor = floors
            .get_at(&self.group_id, &self.owner_agent_id, now_ms)
            .unwrap_or(0);
        let cached_owner_floor = match context.cached_card {
            Some(cached)
                if cached.group_id.eq_ignore_ascii_case(&self.group_id)
                    && cached
                        .owner_agent_id
                        .eq_ignore_ascii_case(&self.owner_agent_id) =>
            {
                let effective_trust = context
                    .cached_trust
                    .cloned()
                    .unwrap_or_else(|| CachedCardTrust::inferred_without_delegation(cached));
                if matches!(effective_trust, CachedCardTrust::OwnerSigned) {
                    cached
                        .delegation_floor
                        .filter(|&f| f > 0 && f <= cached.revision)
                        .unwrap_or(0)
                } else {
                    0
                }
            }
            _ => 0,
        };
        let effective_floor = register_floor.max(cached_owner_floor);
        if self.granted_at_revision < effective_floor {
            return Err(DelegationFailure::Floored);
        }

        let mut delegate_arr = [0u8; RAW_ID_BYTES];
        delegate_arr.copy_from_slice(&delegate_raw);
        let mut owner_arr = [0u8; RAW_ID_BYTES];
        owner_arr.copy_from_slice(&owner_raw);
        if revocations.is_agent_revoked(&AgentId(delegate_arr))
            || revocations.is_agent_revoked(&AgentId(owner_arr))
        {
            return Err(DelegationFailure::Invalid);
        }

        let pubkey =
            MlDsaPublicKey::from_bytes(&owner_pk_raw).map_err(|_| DelegationFailure::Invalid)?;
        let derived = ant_quic::derive_peer_id_from_public_key(&pubkey).0;
        if derived.as_slice() != owner_raw.as_slice() {
            return Err(DelegationFailure::Invalid);
        }
        let sig = MlDsaSignature::from_bytes(&sig_raw).map_err(|_| DelegationFailure::Invalid)?;
        let canonical = Self::encode_canonical_raw(&CanonicalDelegationFields {
            version: self.version,
            group_raw: &group_raw,
            owner_raw: &owner_raw,
            owner_pk_raw: &owner_pk_raw,
            delegate_raw: &delegate_raw,
            granted_at_revision: self.granted_at_revision,
            issued_at: self.issued_at,
            expires_at: self.expires_at,
        });
        verify_with_ml_dsa(&pubkey, &canonical, &sig).map_err(|_| DelegationFailure::Invalid)?;
        Ok(())
    }

    /// Verify a delegation delivered to a promoted/re-minted admin outside a
    /// `GroupCard` (e.g. on `MemberRoleUpdated`).
    #[allow(clippy::too_many_arguments)]
    pub fn verify_for_admin_delivery(
        &self,
        expected_group_id: &str,
        expected_owner_agent_id: &str,
        expected_delegate_agent_id: &str,
        current_revision: u64,
        admission: GroupAdmission,
        now_ms: u64,
        revocations: &RevocationSet,
        floors: &DelegationFloorRegister,
    ) -> Result<(), DelegationFailure> {
        let synthetic = GroupCard {
            group_id: expected_group_id.to_string(),
            name: String::new(),
            description: String::new(),
            avatar_url: None,
            banner_url: None,
            tags: Vec::new(),
            policy_summary: GroupPolicySummary {
                discoverability: crate::groups::policy::GroupDiscoverability::PublicDirectory,
                admission,
                confidentiality: crate::groups::policy::GroupConfidentiality::MlsEncrypted,
                read_access: crate::groups::policy::GroupReadAccess::MembersOnly,
                write_access: crate::groups::policy::GroupWriteAccess::MembersOnly,
            },
            owner_agent_id: expected_owner_agent_id.to_string(),
            admin_count: 0,
            member_count: 0,
            created_at: 0,
            updated_at: 0,
            request_access_enabled: false,
            metadata_topic: None,
            revision: current_revision,
            state_hash: String::new(),
            prev_state_hash: None,
            issued_at: 0,
            expires_at: 0,
            authority_agent_id: expected_delegate_agent_id.to_string(),
            authority_public_key: String::new(),
            withdrawn: false,
            signature: String::new(),
            delegation: None,
            delegation_floor: None,
            creation_nonce: None,
        };
        self.verify(
            &synthetic,
            &DelegationContext::default(),
            now_ms,
            revocations,
            floors,
        )
    }
}

/// One persisted entry in [`DelegationFloorRegister`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegationFloorEntry {
    pub floor: u64,
    pub updated_at_ms: u64,
    pub expires_at_ms: u64,
    #[serde(default)]
    pub seq: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedFloorRecord {
    group_id: String,
    owner_agent_id: String,
    floor: u64,
    updated_at_ms: u64,
    expires_at_ms: u64,
    #[serde(default)]
    seq: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PersistedFloorRegisterFile {
    #[serde(default)]
    entries: Vec<PersistedFloorRecord>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    fail_closed_unknown_floors: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fail_closed_since_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    reseeded_owners: Vec<(String, String)>,
}

/// Persistent monotonic register of owner-signed delegation floors, keyed by
/// normalised lowercase `(group_id, owner_agent_id)`.
///
/// Decoupled from the 24 h card cache so cache pruning cannot resurrect a
/// demoted admin. Entries for `(group_id, owner_agent_id)` pairs held locally
/// in `named_groups` (memberships and stubs) are pinned against both per-owner
/// and global LRU eviction; non-expired `OwnerSigned` and `Delegated` pairs in
/// the live group card cache are additionally pinned against global LRU
/// eviction only (bounded by the card cache cap) while still counting against
/// the per-owner cap and unpinned reseed limits. Remaining unpinned entries are
/// bounded both globally and per normalised `owner_agent_id`.
#[derive(Debug, Clone)]
pub struct DelegationFloorRegister {
    entries: BTreeMap<(String, String), DelegationFloorEntry>,
    fail_closed_unknown_floors: bool,
    fail_closed_since_ms: Option<u64>,
    reseeded_owners: BTreeSet<(String, String)>,
    persist_blocked: bool,
    mutation_gen: u64,
    global_unpinned_cap: usize,
    per_owner_unpinned_cap: usize,
    next_seq: u64,
}

impl Default for DelegationFloorRegister {
    fn default() -> Self {
        Self::new(
            DEFAULT_FLOOR_REGISTER_UNPINNED_CAP,
            DEFAULT_FLOOR_REGISTER_PER_OWNER_CAP,
        )
    }
}

impl DelegationFloorRegister {
    #[must_use]
    pub fn new(global_unpinned_cap: usize, per_owner_unpinned_cap: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            fail_closed_unknown_floors: false,
            fail_closed_since_ms: None,
            reseeded_owners: BTreeSet::new(),
            persist_blocked: false,
            mutation_gen: 0,
            global_unpinned_cap: global_unpinned_cap.max(1),
            per_owner_unpinned_cap: per_owner_unpinned_cap.max(1),
            next_seq: 1,
        }
    }

    fn norm_key(group_id: &str, owner_agent_id: &str) -> (String, String) {
        (
            group_id.to_ascii_lowercase(),
            owner_agent_id.to_ascii_lowercase(),
        )
    }

    fn current_unix_ms() -> u64 {
        u64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
        )
        .unwrap_or(u64::MAX)
    }

    /// True when the register is flagged fail-closed after a corrupt or
    /// unreadable persisted file.
    #[must_use]
    pub fn is_fail_closed(&self) -> bool {
        self.fail_closed_unknown_floors
    }

    /// True when fail-closed mode is still active at `now_ms`.
    #[must_use]
    pub fn is_fail_closed_at(&self, now_ms: u64) -> bool {
        if !self.fail_closed_unknown_floors {
            return false;
        }
        match self.fail_closed_since_ms {
            Some(since) => now_ms < since.saturating_add(FLOOR_REGISTER_TTL_MS),
            None => true,
        }
    }

    /// Timestamp when fail-closed mode started, if active.
    #[must_use]
    pub fn fail_closed_since_ms(&self) -> Option<u64> {
        self.fail_closed_since_ms
    }

    /// Number of unfloored owner reseeds recorded during the current
    /// fail-closed window.
    #[must_use]
    pub fn reseeded_owner_count(&self) -> usize {
        self.reseeded_owners.len()
    }

    fn maybe_clear_expired_fail_closed(&mut self, now_ms: u64) -> bool {
        if self.fail_closed_unknown_floors && !self.is_fail_closed_at(now_ms) {
            self.fail_closed_unknown_floors = false;
            self.fail_closed_since_ms = None;
            self.reseeded_owners.clear();
            self.mutation_gen = self.mutation_gen.saturating_add(1);
            return true;
        }
        false
    }

    /// Monotonic local mutation counter used to coalesce concurrent saves.
    #[must_use]
    pub fn mutation_gen(&self) -> u64 {
        self.mutation_gen
    }

    /// Number of stored `(group_id, owner_agent_id)` entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Number of stored entries for a normalised `owner_agent_id`.
    #[must_use]
    pub fn owner_entry_count(&self, owner_agent_id: &str) -> usize {
        let owner_norm = owner_agent_id.to_ascii_lowercase();
        self.entries
            .keys()
            .filter(|(_, owner)| owner == &owner_norm)
            .count()
    }

    /// Look up the stored floor for `(group_id, owner_agent_id)` without
    /// checking expiry.
    #[must_use]
    pub fn get(&self, group_id: &str, owner_agent_id: &str) -> Option<u64> {
        let key = Self::norm_key(group_id, owner_agent_id);
        self.entries.get(&key).map(|e| e.floor)
    }

    /// Look up the live (unexpired at `now_ms`) floor for `(group_id, owner_agent_id)`.
    ///
    /// While fail-closed mode is active at `now_ms` after a corrupt persisted
    /// file, any `(group_id, owner_agent_id)` without a live entry and not
    /// re-seeded returns `Some(u64::MAX)` so delegated cards are refused.
    #[must_use]
    pub fn get_at(&self, group_id: &str, owner_agent_id: &str, now_ms: u64) -> Option<u64> {
        let key = Self::norm_key(group_id, owner_agent_id);
        if let Some(floor) = self
            .entries
            .get(&key)
            .filter(|e| now_ms < e.expires_at_ms)
            .map(|e| e.floor)
        {
            return Some(floor);
        }
        if self.is_fail_closed_at(now_ms) && !self.reseeded_owners.contains(&key) {
            return Some(u64::MAX);
        }
        None
    }

    /// Drop entries whose TTL expired at or before `now_ms`, and clear
    /// fail-closed mode once its TTL window has elapsed.
    pub fn prune_expired(&mut self, now_ms: u64) -> usize {
        self.maybe_clear_expired_fail_closed(now_ms);
        let before = self.entries.len();
        self.entries.retain(|_, e| now_ms < e.expires_at_ms);
        before.saturating_sub(self.entries.len())
    }

    /// Record a monotonic floor for `(group_id, owner_agent_id)`.
    ///
    /// Floors of `0` are never stored. `is_pinned` receives the normalised
    /// lowercase `(group_id, owner_agent_id)` and protects the held owner of a
    /// locally held group (membership or stub) from LRU eviction. It must not
    /// pin on group id alone: any stranger can name a held group under a fresh
    /// owner key. Unpinned caps are enforced on every insert.
    /// Returns `true` when the register state changed.
    pub fn record(
        &mut self,
        group_id: &str,
        owner_agent_id: &str,
        floor: u64,
        now_ms: u64,
        is_pinned: impl Fn(&str, &str) -> bool,
    ) -> bool {
        self.record_with_global_pin(
            group_id,
            owner_agent_id,
            floor,
            now_ms,
            &is_pinned,
            |_, _| false,
        )
    }

    pub fn record_with_global_pin(
        &mut self,
        group_id: &str,
        owner_agent_id: &str,
        floor: u64,
        now_ms: u64,
        is_pinned: impl Fn(&str, &str) -> bool,
        is_global_pinned: impl Fn(&str, &str) -> bool,
    ) -> bool {
        if floor == 0 || group_id.is_empty() || owner_agent_id.is_empty() {
            return false;
        }
        let fail_closed_cleared = self.maybe_clear_expired_fail_closed(now_ms);
        self.entries.retain(|_, e| now_ms < e.expires_at_ms);
        let key = Self::norm_key(group_id, owner_agent_id);
        let expires_at_ms = now_ms.saturating_add(FLOOR_REGISTER_TTL_MS);

        if let Some(existing) = self.entries.get_mut(&key) {
            if floor < existing.floor {
                // Safe not to refresh `expires_at_ms`: `FLOOR_REGISTER_TTL_MS >=
                // MAX_DELEGATION_VALIDITY_MS`, so any delegation predating
                // `existing.floor` has already expired before `existing.expires_at_ms`.
                return fail_closed_cleared;
            }
            let seq = self.next_seq;
            self.next_seq = self.next_seq.saturating_add(1);
            let changed = fail_closed_cleared
                || floor > existing.floor
                || expires_at_ms > existing.expires_at_ms
                || now_ms > existing.updated_at_ms;
            existing.floor = existing.floor.max(floor);
            existing.updated_at_ms = existing.updated_at_ms.max(now_ms);
            existing.expires_at_ms = existing.expires_at_ms.max(expires_at_ms);
            existing.seq = seq;
            if changed {
                self.mutation_gen = self.mutation_gen.saturating_add(1);
            }
            return changed;
        }

        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let owner_norm = key.1.clone();
        self.entries.insert(
            key,
            DelegationFloorEntry {
                floor,
                updated_at_ms: now_ms,
                expires_at_ms,
                seq,
            },
        );

        self.enforce_per_owner_cap(&owner_norm, &is_pinned);
        self.enforce_global_cap(&|g, o| is_pinned(g, o) || is_global_pinned(g, o));
        self.mutation_gen = self.mutation_gen.saturating_add(1);
        true
    }

    /// Apply the design §5 owner-gated update rule from a signature-verified
    /// card. Returns `true` when the register changed.
    pub fn record_from_verified_card(
        &mut self,
        card: &GroupCard,
        was_admitted_replace: bool,
        cached_owner_matches: bool,
        stub_genesis_owner_matches: bool,
        now_ms: u64,
        is_pinned: impl Fn(&str, &str) -> bool,
    ) -> bool {
        self.record_from_verified_card_with_global_pin(
            card,
            was_admitted_replace,
            cached_owner_matches,
            stub_genesis_owner_matches,
            now_ms,
            &is_pinned,
            |_, _| false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_from_verified_card_with_global_pin(
        &mut self,
        card: &GroupCard,
        was_admitted_replace: bool,
        cached_owner_matches: bool,
        stub_genesis_owner_matches: bool,
        now_ms: u64,
        is_pinned: impl Fn(&str, &str) -> bool,
        is_global_pinned: impl Fn(&str, &str) -> bool,
    ) -> bool {
        if card.revision == u64::MAX
            || card.owner_agent_id.is_empty()
            || !card
                .authority_agent_id
                .eq_ignore_ascii_case(&card.owner_agent_id)
        {
            return false;
        }
        if !(was_admitted_replace || cached_owner_matches || stub_genesis_owner_matches) {
            return false;
        }
        if let Some(floor) = card.delegation_floor {
            if floor == 0 || floor > card.revision {
                return false;
            }
            return self.record_with_global_pin(
                &card.group_id,
                &card.owner_agent_id,
                floor,
                now_ms,
                is_pinned,
                is_global_pinned,
            );
        }
        let fail_closed_cleared = self.maybe_clear_expired_fail_closed(now_ms);
        if self.fail_closed_unknown_floors {
            // An unfloored owner card issued at or before the corruption
            // timestamp may predate a demotion whose floor was lost.
            let issued_after_corruption = self
                .fail_closed_since_ms
                .is_some_and(|since| card.issued_at > since);
            if !issued_after_corruption {
                return fail_closed_cleared;
            }
            let key = Self::norm_key(&card.group_id, &card.owner_agent_id);
            if self.reseeded_owners.contains(&key) {
                return fail_closed_cleared;
            }
            if !is_pinned(&key.0, &key.1) {
                let owner_unpinned = self
                    .reseeded_owners
                    .iter()
                    .filter(|(g, o)| o == &key.1 && !is_pinned(g, o))
                    .count();
                let global_unpinned = self
                    .reseeded_owners
                    .iter()
                    .filter(|(g, o)| !is_pinned(g, o))
                    .count();
                if owner_unpinned >= self.per_owner_unpinned_cap
                    || global_unpinned >= self.global_unpinned_cap
                {
                    return fail_closed_cleared;
                }
            }
            if self.reseeded_owners.insert(key) {
                self.mutation_gen = self.mutation_gen.saturating_add(1);
                return true;
            }
        }
        fail_closed_cleared
    }

    fn enforce_per_owner_cap(&mut self, owner_norm: &str, is_pinned: &impl Fn(&str, &str) -> bool) {
        let mut unpinned: Vec<((String, String), u64, u64)> = self
            .entries
            .iter()
            .filter(|((g, o), _)| o == owner_norm && !is_pinned(g, o))
            .map(|(k, e)| (k.clone(), e.updated_at_ms, e.seq))
            .collect();
        if unpinned.len() <= self.per_owner_unpinned_cap {
            return;
        }
        let to_evict = unpinned.len() - self.per_owner_unpinned_cap;
        unpinned.sort_unstable_by_key(|(_, updated, seq)| (*updated, *seq));
        for (key, _, _) in unpinned.into_iter().take(to_evict) {
            self.entries.remove(&key);
        }
    }

    fn enforce_global_cap(&mut self, is_pinned: &impl Fn(&str, &str) -> bool) {
        let mut unpinned: Vec<((String, String), u64, u64)> = self
            .entries
            .iter()
            .filter(|((g, o), _)| !is_pinned(g, o))
            .map(|(k, e)| (k.clone(), e.updated_at_ms, e.seq))
            .collect();
        if unpinned.len() <= self.global_unpinned_cap {
            return;
        }
        let to_evict = unpinned.len() - self.global_unpinned_cap;
        unpinned.sort_unstable_by_key(|(_, updated, seq)| (*updated, *seq));
        for (key, _, _) in unpinned.into_iter().take(to_evict) {
            self.entries.remove(&key);
        }
    }

    /// Serialize this register as JSON bytes.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, serde_json::Error> {
        let file = PersistedFloorRegisterFile {
            entries: self
                .entries
                .iter()
                .map(|((g, o), e)| PersistedFloorRecord {
                    group_id: g.clone(),
                    owner_agent_id: o.clone(),
                    floor: e.floor,
                    updated_at_ms: e.updated_at_ms,
                    expires_at_ms: e.expires_at_ms,
                    seq: e.seq,
                })
                .collect(),
            fail_closed_unknown_floors: self.fail_closed_unknown_floors,
            fail_closed_since_ms: self.fail_closed_since_ms,
            reseeded_owners: self.reseeded_owners.iter().cloned().collect(),
        };
        serde_json::to_vec(&file)
    }

    /// Restore a register from JSON bytes (normalising keys and dropping any
    /// invalid floor-0 entries).
    ///
    /// Caps and pinning are intentionally not enforced during deserialization:
    /// whether a group is pinned depends on external runtime state (local
    /// memberships and stubs) unavailable here, and evicting without the pin
    /// predicate could drop a pinned group's floor across a restart and
    /// resurrect a demoted admin. The local daemon enforces both per-owner and
    /// global unpinned caps on every [`Self::record`] call against the live
    /// pin predicate before persisting.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        let file: PersistedFloorRegisterFile = serde_json::from_slice(bytes)?;
        let mut reg = Self {
            fail_closed_unknown_floors: file.fail_closed_unknown_floors,
            fail_closed_since_ms: file.fail_closed_since_ms,
            ..Self::default()
        };
        for (g, o) in file.reseeded_owners {
            if !g.is_empty() && !o.is_empty() {
                reg.reseeded_owners.insert(Self::norm_key(&g, &o));
            }
        }
        let mut max_seq = 0u64;
        for rec in file.entries {
            if rec.floor == 0 || rec.group_id.is_empty() || rec.owner_agent_id.is_empty() {
                continue;
            }
            let key = Self::norm_key(&rec.group_id, &rec.owner_agent_id);
            max_seq = max_seq.max(rec.seq);
            reg.entries
                .entry(key)
                .and_modify(|e| {
                    if rec.floor > e.floor {
                        e.floor = rec.floor;
                    }
                    e.updated_at_ms = e.updated_at_ms.max(rec.updated_at_ms);
                    e.expires_at_ms = e.expires_at_ms.max(rec.expires_at_ms);
                    e.seq = e.seq.max(rec.seq);
                })
                .or_insert(DelegationFloorEntry {
                    floor: rec.floor,
                    updated_at_ms: rec.updated_at_ms,
                    expires_at_ms: rec.expires_at_ms,
                    seq: rec.seq,
                });
        }
        reg.next_seq = max_seq.saturating_add(1).max(1);
        Ok(reg)
    }

    /// Load a persisted floor register from `path` (returns default if absent).
    ///
    /// On a corrupt or unreadable file, preserves a durable backup of the
    /// corrupt file and atomically replaces `path` with a fail-closed marker
    /// stamped with the current timestamp (so `path` is never absent across a
    /// crash). Fail-closed mode expires automatically after
    /// `FLOOR_REGISTER_TTL_MS`.
    pub async fn load_from(path: &Path) -> Self {
        Self::load_from_at(path, Self::current_unix_ms()).await
    }

    /// Deterministic-clock variant of [`Self::load_from`].
    pub async fn load_from_at(path: &Path, now_ms: u64) -> Self {
        match tokio::fs::read(path).await {
            Ok(bytes) => match Self::from_json_bytes(&bytes) {
                Ok(mut reg) => {
                    if reg.fail_closed_unknown_floors && reg.fail_closed_since_ms.is_none() {
                        reg.fail_closed_since_ms = Some(now_ms);
                        reg.mutation_gen = reg.mutation_gen.saturating_add(1);
                        let _ = reg.save_to(path).await;
                    } else if reg.maybe_clear_expired_fail_closed(now_ms) {
                        let _ = reg.save_to(path).await;
                    }
                    reg
                }
                Err(e) => {
                    tracing::error!(
                        path = %path.display(),
                        "corrupt persisted delegation floor register ({e}); failing closed until owner cards re-seed floors or TTL elapses"
                    );
                    let file_name = path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "delegation-floors.json".to_string());
                    let aside = path.with_file_name(format!("{file_name}.corrupt.{now_ms}"));
                    // Preserve the corrupt bytes atomically before touching `path` so
                    // a crash or write failure never leaves `path` missing (fail-open).
                    if let Err(backup_err) =
                        crate::secret_file::write_secret_file(&aside, &bytes).await
                    {
                        tracing::error!(
                            path = %path.display(),
                            backup = %aside.display(),
                            "failed to archive corrupt delegation floor register ({backup_err}); keeping corrupt file and refusing writes"
                        );
                        return Self {
                            fail_closed_unknown_floors: true,
                            fail_closed_since_ms: Some(now_ms),
                            persist_blocked: true,
                            ..Self::default()
                        };
                    }
                    tracing::error!(
                        from = %path.display(),
                        to = %aside.display(),
                        "archived corrupt delegation floor register"
                    );
                    let mut reg = Self {
                        fail_closed_unknown_floors: true,
                        fail_closed_since_ms: Some(now_ms),
                        ..Self::default()
                    };
                    if let Err(save_err) = reg.save_to(path).await {
                        tracing::error!(
                            path = %path.display(),
                            "failed to persist fail-closed delegation floor marker ({save_err}); keeping corrupt file and refusing writes"
                        );
                        reg.persist_blocked = true;
                    }
                    reg
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Self::default(),
            Err(e) => {
                tracing::error!(
                    path = %path.display(),
                    "failed to read persisted delegation floor register ({e}); failing closed and refusing writes"
                );
                Self {
                    fail_closed_unknown_floors: true,
                    fail_closed_since_ms: Some(now_ms),
                    persist_blocked: true,
                    ..Self::default()
                }
            }
        }
    }

    /// Persist this floor register durably and atomically (unique temp file +
    /// fsync + atomic rename + parent dir fsync) to `path`.
    pub async fn save_to(&self, path: &Path) -> std::io::Result<()> {
        if self.persist_blocked {
            return Err(std::io::Error::other(
                "refusing to overwrite un-archived corrupt delegation floor register",
            ));
        }
        let bytes = self
            .to_json_bytes()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        crate::secret_file::write_secret_file(path, &bytes).await
    }
}

/// Public-facing card for a discoverable group.
///
/// Contains the information a non-member needs to decide whether to request
/// access. Does NOT include private content, roster, or encrypted data.
///
/// Phase D.3 fields (`revision`, `state_hash`, `prev_state_hash`,
/// `issued_at`, `expires_at`, `authority_agent_id`, `authority_public_key`,
/// `withdrawn`, `signature`) are serde-default for backward compatibility
/// with pre-D.3 blobs. Newly-issued cards set all of them and are signed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupCard {
    pub group_id: String,
    pub name: String,
    pub description: String,
    #[serde(default)]
    pub avatar_url: Option<String>,
    #[serde(default)]
    pub banner_url: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub policy_summary: GroupPolicySummary,
    pub owner_agent_id: String,
    pub admin_count: u32,
    pub member_count: u32,
    pub created_at: u64,
    pub updated_at: u64,
    pub request_access_enabled: bool,
    /// Bootstrap hint for non-member stubs so they can publish metadata-plane
    /// request events to the authority's actual topic. For newly signed cards
    /// this field is part of the v2 card signature domain.
    #[serde(default)]
    pub metadata_topic: Option<String>,

    /// Monotonic revision of the signed state commit this card represents.
    /// Higher revisions supersede lower ones immediately.
    #[serde(default)]
    pub revision: u64,
    /// `state_hash` of the commit this card derives from.
    #[serde(default)]
    pub state_hash: String,
    /// Previous `state_hash` for chain linking on the directory plane.
    #[serde(default)]
    pub prev_state_hash: Option<String>,
    /// Unix milliseconds when the card was issued.
    #[serde(default)]
    pub issued_at: u64,
    /// Unix milliseconds after which the card is cache-cleanup candidate.
    /// TTL is **not** the primary validity mechanism — higher revisions
    /// supersede older cards immediately regardless of expiry.
    #[serde(default)]
    pub expires_at: u64,
    /// Hex agent_id of the authority who signed this card (owner/admin).
    #[serde(default)]
    pub authority_agent_id: String,
    /// Hex ML-DSA-65 public key of the authority, for standalone verify.
    #[serde(default)]
    pub authority_public_key: String,
    /// Withdrawal marker — `true` means this card supersedes any previous
    /// public card and signals the group has been hidden/deleted.
    #[serde(default)]
    pub withdrawn: bool,
    /// Hex ML-DSA-65 signature over the canonical card bytes.
    #[serde(default)]
    pub signature: String,
    /// Optional owner-signed delegation proof authorizing a non-owner admin
    /// to publish cards for this group while the owner is offline.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegation: Option<CardDelegation>,
    /// Optional owner-signed minimum `granted_at_revision` for delegations.
    /// Covered by the v3 card signature; invalid if `Some(0)`, `> revision`,
    /// or carried on a non-owner card.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegation_floor: Option<u64>,
    /// Optional 32-byte hex genesis nonce proving `group_id` derives from
    /// `(owner_agent_id, created_at, creation_nonce)`. Excluded from ML-DSA
    /// signable bytes so existing peers continue to verify signatures.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creation_nonce: Option<String>,
}

impl GroupCard {
    fn signable_bytes_legacy(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(512);
        buf.extend_from_slice(CARD_SIGNATURE_DOMAIN);
        push_len_prefixed(&mut buf, self.group_id.as_bytes());
        buf.extend_from_slice(&self.revision.to_le_bytes());
        push_len_prefixed(&mut buf, self.state_hash.as_bytes());
        push_len_prefixed(
            &mut buf,
            self.prev_state_hash.as_deref().unwrap_or("").as_bytes(),
        );
        buf.extend_from_slice(&self.issued_at.to_le_bytes());
        buf.extend_from_slice(&self.expires_at.to_le_bytes());
        push_len_prefixed(&mut buf, self.name.as_bytes());
        push_len_prefixed(&mut buf, self.description.as_bytes());
        push_len_prefixed(
            &mut buf,
            self.avatar_url.as_deref().unwrap_or("").as_bytes(),
        );
        push_len_prefixed(
            &mut buf,
            self.banner_url.as_deref().unwrap_or("").as_bytes(),
        );
        let mut tags = self.tags.clone();
        tags.sort();
        tags.dedup();
        buf.extend_from_slice(&(tags.len() as u32).to_le_bytes());
        for t in &tags {
            push_len_prefixed(&mut buf, t.as_bytes());
        }
        let policy_bytes = bincode::serialize(&self.policy_summary).unwrap_or_default();
        push_len_prefixed(&mut buf, &policy_bytes);
        push_len_prefixed(&mut buf, self.owner_agent_id.as_bytes());
        buf.extend_from_slice(&self.admin_count.to_le_bytes());
        buf.extend_from_slice(&self.member_count.to_le_bytes());
        buf.extend_from_slice(&self.created_at.to_le_bytes());
        buf.extend_from_slice(&self.updated_at.to_le_bytes());
        buf.push(if self.request_access_enabled { 1 } else { 0 });
        buf.push(if self.withdrawn { 1 } else { 0 });
        push_len_prefixed(&mut buf, self.authority_agent_id.as_bytes());
        push_len_prefixed(&mut buf, self.authority_public_key.as_bytes());
        buf
    }

    /// Canonical v2 bytes signed by the authority to produce `signature`.
    #[must_use]
    pub fn signable_bytes(&self) -> Vec<u8> {
        let mut buf = self.signable_bytes_legacy();
        push_len_prefixed(
            &mut buf,
            self.metadata_topic.as_deref().unwrap_or("").as_bytes(),
        );
        buf
    }

    /// Canonical v3 bytes covering `delegation_floor`: v2 bytes `|| 0x01 || floor.to_le_bytes()`.
    #[must_use]
    pub fn signable_bytes_v3(&self, floor: u64) -> Vec<u8> {
        let mut buf = self.signable_bytes();
        buf.push(0x01);
        buf.extend_from_slice(&floor.to_le_bytes());
        buf
    }

    /// Sign this card with the given authority keypair. Populates
    /// `authority_agent_id`, `authority_public_key`, and `signature`.
    ///
    /// Signs v3 bytes when `delegation_floor` is `Some` (and rejects invalid
    /// floor values: `0`, non-owner signer, or `floor > revision`).
    pub fn sign(&mut self, keypair: &AgentKeypair) -> Result<(), ApplyError> {
        self.authority_agent_id = hex::encode(keypair.agent_id().as_bytes());
        self.authority_public_key = hex::encode(keypair.public_key().as_bytes());
        self.signature = String::new();
        let bytes = if let Some(floor) = self.delegation_floor {
            if floor == 0 {
                return Err(ApplyError::InvalidSignature(
                    "delegation_floor 0 is invalid".into(),
                ));
            }
            if !self
                .authority_agent_id
                .eq_ignore_ascii_case(&self.owner_agent_id)
            {
                return Err(ApplyError::InvalidSignature(
                    "delegation_floor is only valid on owner-signed cards".into(),
                ));
            }
            if floor > self.revision {
                return Err(ApplyError::InvalidSignature(
                    "delegation_floor exceeds card revision".into(),
                ));
            }
            self.signable_bytes_v3(floor)
        } else {
            self.signable_bytes()
        };
        let sig = sign_with_ml_dsa(keypair.secret_key(), &bytes)
            .map_err(|e| ApplyError::InvalidSignature(format!("card sign: {e:?}")))?;
        self.signature = hex::encode(sig.as_bytes());
        Ok(())
    }

    /// Verify the authority signature on this card.
    ///
    /// Checks:
    /// - unknown policy variants are rejected,
    /// - if `delegation_floor` is present, it is `> 0`, `<= revision`, carried
    ///   only on an owner-signed card, and verified strictly under v3 (no
    ///   v2/legacy fallback),
    /// - `authority_public_key` hex decodes to a valid ML-DSA-65 key,
    /// - the derived AgentId matches `authority_agent_id`,
    /// - `signature` verifies over the required signable bytes.
    pub fn verify_signature(&self) -> Result<(), ApplyError> {
        crate::wire_compat::reject_unknown("GroupCard", self)
            .map_err(|e| ApplyError::InvalidSignature(e.to_string()))?;
        if self.signature.is_empty() || self.authority_public_key.is_empty() {
            return Err(ApplyError::InvalidSignature("missing signature".into()));
        }
        if let Some(floor) = self.delegation_floor {
            if floor == 0 {
                return Err(ApplyError::InvalidSignature(
                    "delegation_floor 0 is invalid".into(),
                ));
            }
            if !self
                .authority_agent_id
                .eq_ignore_ascii_case(&self.owner_agent_id)
            {
                return Err(ApplyError::InvalidSignature(
                    "delegation_floor is only valid on owner-signed cards".into(),
                ));
            }
            if floor > self.revision {
                return Err(ApplyError::InvalidSignature(
                    "delegation_floor exceeds card revision".into(),
                ));
            }
        }
        let pubkey_bytes = hex::decode(&self.authority_public_key)
            .map_err(|e| ApplyError::InvalidSignature(format!("bad pubkey hex: {e}")))?;
        let pubkey = MlDsaPublicKey::from_bytes(&pubkey_bytes)
            .map_err(|e| ApplyError::InvalidSignature(format!("bad pubkey: {e:?}")))?;
        let derived = hex::encode(ant_quic::derive_peer_id_from_public_key(&pubkey).0);
        if derived != self.authority_agent_id {
            return Err(ApplyError::InvalidSignature(format!(
                "authority_agent_id {} != derived {}",
                self.authority_agent_id, derived
            )));
        }
        let sig_bytes = hex::decode(&self.signature)
            .map_err(|e| ApplyError::InvalidSignature(format!("bad sig hex: {e}")))?;
        let sig = MlDsaSignature::from_bytes(&sig_bytes)
            .map_err(|e| ApplyError::InvalidSignature(format!("bad sig: {e:?}")))?;
        if let Some(floor) = self.delegation_floor {
            return verify_with_ml_dsa(&pubkey, &self.signable_bytes_v3(floor), &sig).map_err(
                |_| ApplyError::InvalidSignature("card verify failed for v3 domain".into()),
            );
        }
        if verify_with_ml_dsa(&pubkey, &self.signable_bytes(), &sig).is_ok() {
            return Ok(());
        }
        if self.metadata_topic.is_none()
            && verify_with_ml_dsa(&pubkey, &self.signable_bytes_legacy(), &sig).is_ok()
        {
            return Ok(());
        }
        Err(ApplyError::InvalidSignature(
            "card verify failed for both v2 and legacy domains".into(),
        ))
    }

    /// Seconds-since-epoch convenience for default card TTL.
    #[must_use]
    pub fn default_ttl_secs() -> u64 {
        DEFAULT_CARD_TTL_SECS
    }

    /// Helper: decide whether `other` supersedes `self` for the same `group_id`.
    /// Higher `revision` wins; on ties the higher `issued_at` wins. Caller
    /// must have verified both signatures first.
    #[must_use]
    pub fn supersedes(&self, other: &GroupCard) -> bool {
        if !self.group_id.eq_ignore_ascii_case(&other.group_id) {
            return false;
        }
        self.revision > other.revision
            || (self.revision == other.revision && self.issued_at > other.issued_at)
    }

    /// True when the card carries an authority signature. This does not
    /// verify it: callers run [`Self::verify_signature`] first.
    #[must_use]
    pub fn is_signed(&self) -> bool {
        !self.signature.is_empty() && !self.authority_public_key.is_empty()
    }

    /// True when `creation_nonce` proves `group_id` derives from
    /// `(owner_agent_id, created_at, creation_nonce)`.
    #[must_use]
    pub fn is_genesis_proven(&self) -> bool {
        verify_creation_nonce(self)
    }

    /// Unix milliseconds after which this card is no longer live. A card
    /// without a usable `expires_at` lives one default TTL from `issued_at`.
    #[must_use]
    pub fn expiry_millis(&self) -> u64 {
        if self.expires_at > self.issued_at {
            self.expires_at
        } else {
            self.issued_at
                .saturating_add(Self::default_ttl_secs().saturating_mul(1_000))
        }
    }

    /// Whether the card is past its expiry by more than the clock allowance.
    /// Such a card is not admitted, advertised, served or listed.
    #[must_use]
    pub(crate) fn is_expired_at(&self, now_ms: u64) -> bool {
        self.expiry_millis().saturating_add(MAX_CLOCK_SKEW_MS) < now_ms
    }

    /// Decide whether this card can take the place of `cached`, the live
    /// cached card for the same group (legacy wrapper without delegation/floor
    /// state: treats any attached `delegation` as absent per design §4.2).
    #[must_use]
    pub fn replacement_verdict(
        &self,
        cached: Option<&GroupCard>,
        roster_admins: &BTreeSet<String>,
    ) -> CardReplacement {
        let roster_opt = (!roster_admins.is_empty()).then_some(roster_admins);
        let empty_revocations = RevocationSet::default();
        let empty_floors = DelegationFloorRegister::default();
        let stripped;
        let card = if self.delegation.is_some() {
            stripped = GroupCard {
                delegation: None,
                ..self.clone()
            };
            &stripped
        } else {
            self
        };
        card.replacement_verdict_with_delegation(
            cached,
            None,
            roster_opt,
            0,
            &empty_revocations,
            &empty_floors,
        )
        .replacement
    }

    /// Like [`Self::replacement_verdict`], for a withdrawal card that would
    /// remove `cached` (legacy wrapper without delegation/floor state: treats
    /// any attached `delegation` as absent per design §4.2).
    #[must_use]
    pub fn withdrawal_verdict(
        &self,
        cached: Option<&GroupCard>,
        roster_admins: &BTreeSet<String>,
    ) -> CardReplacement {
        let roster_opt = (!roster_admins.is_empty()).then_some(roster_admins);
        let empty_revocations = RevocationSet::default();
        let empty_floors = DelegationFloorRegister::default();
        let stripped;
        let card = if self.delegation.is_some() {
            stripped = GroupCard {
                delegation: None,
                ..self.clone()
            };
            &stripped
        } else {
            self
        };
        card.withdrawal_verdict_with_delegation(
            cached,
            None,
            roster_opt,
            0,
            &empty_revocations,
            &empty_floors,
        )
        .replacement
    }

    /// Full delegation- and floor-aware replacement verdict (design §4.5).
    ///
    /// Pass `roster_admins = Some(admins)` when this node is an active member
    /// (authority is checked against `roster_admins`, with valid delegations
    /// verified only to record `Delegated` trust provenance), and `None` for non-members.
    #[must_use]
    pub fn replacement_verdict_with_delegation(
        &self,
        cached: Option<&GroupCard>,
        cached_trust: Option<&CachedCardTrust>,
        roster_admins: Option<&BTreeSet<String>>,
        now_ms: u64,
        revocations: &RevocationSet,
        floors: &DelegationFloorRegister,
    ) -> CardVerdict {
        let ctx = DelegationContext {
            cached_card: cached,
            cached_trust,
            stub_genesis_owner: None,
        };
        self.replacement_verdict_with_context(&ctx, roster_admins, now_ms, revocations, floors)
    }

    /// Full delegation- and floor-aware replacement verdict using an explicit
    /// [`DelegationContext`] (including `stub_genesis_owner` for §4.6 defence in depth).
    #[must_use]
    pub fn replacement_verdict_with_context(
        &self,
        ctx: &DelegationContext<'_>,
        roster_admins: Option<&BTreeSet<String>>,
        now_ms: u64,
        revocations: &RevocationSet,
        floors: &DelegationFloorRegister,
    ) -> CardVerdict {
        self.authority_verdict_with_delegation(
            ctx.cached_card,
            ctx.cached_trust,
            ctx.stub_genesis_owner,
            roster_admins,
            now_ms,
            revocations,
            floors,
            false,
            |card, cached| card.supersedes(cached),
        )
    }

    /// Full delegation- and floor-aware withdrawal verdict (design §4.5).
    ///
    /// Withdrawals ignore `delegation` entirely on the non-member path.
    #[must_use]
    pub fn withdrawal_verdict_with_delegation(
        &self,
        cached: Option<&GroupCard>,
        cached_trust: Option<&CachedCardTrust>,
        roster_admins: Option<&BTreeSet<String>>,
        now_ms: u64,
        revocations: &RevocationSet,
        floors: &DelegationFloorRegister,
    ) -> CardVerdict {
        self.authority_verdict_with_delegation(
            cached,
            cached_trust,
            None,
            roster_admins,
            now_ms,
            revocations,
            floors,
            true,
            |card, cached| {
                card.revision > cached.revision
                    || (card.revision == cached.revision && card.issued_at >= cached.issued_at)
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn authority_verdict_with_delegation(
        &self,
        cached: Option<&GroupCard>,
        cached_trust: Option<&CachedCardTrust>,
        stub_genesis_owner: Option<&str>,
        roster_admins: Option<&BTreeSet<String>>,
        now_ms: u64,
        revocations: &RevocationSet,
        floors: &DelegationFloorRegister,
        is_withdrawal: bool,
        is_newer: impl Fn(&GroupCard, &GroupCard) -> bool,
    ) -> CardVerdict {
        if self.revision == u64::MAX {
            return CardVerdict::refused(CardRefusal::RevisionCeiling, None);
        }

        // Member path: own roster is authoritative; delegation is only checked
        // to record verified Delegated trust provenance and avoid digest re-pulls.
        if let Some(admins) = roster_admins {
            let mut verdict = self.member_authority_verdict(cached, admins, is_newer);
            if verdict.replacement == CardReplacement::Replace
                && self.is_signed()
                && !self.owner_agent_id.is_empty()
                && !self
                    .authority_agent_id
                    .eq_ignore_ascii_case(&self.owner_agent_id)
            {
                if let Some(del) = self.delegation.as_ref() {
                    let ctx = DelegationContext {
                        cached_card: cached,
                        cached_trust,
                        stub_genesis_owner,
                    };
                    if del.verify(self, &ctx, now_ms, revocations, floors).is_ok() {
                        verdict.admitted_trust = Some(delegated_trust(del));
                    }
                }
            }
            return verdict;
        }

        // Non-member path global precondition: incoming signer not in RevocationSet.
        if self.is_signed() && is_agent_hex_revoked(revocations, &self.authority_agent_id) {
            let is_owner_self = !self.owner_agent_id.is_empty()
                && self
                    .authority_agent_id
                    .eq_ignore_ascii_case(&self.owner_agent_id);
            let delegation_deciding = !is_withdrawal
                && !self.withdrawn
                && !is_owner_self
                && self.delegation.is_some()
                && match cached {
                    None => {
                        floors
                            .get_at(&self.group_id, &self.owner_agent_id, now_ms)
                            .unwrap_or(0)
                            > 0
                    }
                    Some(c) if !c.is_signed() => {
                        floors
                            .get_at(&self.group_id, &self.owner_agent_id, now_ms)
                            .unwrap_or(0)
                            .max(if c.owner_agent_id.is_empty() {
                                0
                            } else {
                                floors
                                    .get_at(&c.group_id, &c.owner_agent_id, now_ms)
                                    .unwrap_or(0)
                            })
                            > 0
                    }
                    Some(c) => {
                        let eff = cached_trust
                            .cloned()
                            .unwrap_or_else(|| CachedCardTrust::inferred_without_delegation(c));
                        let same_key = self
                            .authority_agent_id
                            .eq_ignore_ascii_case(&c.authority_agent_id)
                            && self
                                .authority_public_key
                                .eq_ignore_ascii_case(&c.authority_public_key);
                        !(matches!(eff, CachedCardTrust::Unproven) && same_key)
                    }
                };
            if delegation_deciding {
                return CardVerdict::refused(
                    CardRefusal::Delegation,
                    Some(DelegationFailure::Invalid),
                );
            }
            return CardVerdict::refused(CardRefusal::Authority, None);
        }

        if is_withdrawal || self.withdrawn {
            return self.non_member_withdrawal_verdict(
                cached,
                cached_trust,
                now_ms,
                revocations,
                floors,
                is_newer,
            );
        }

        let is_owner_self = self.is_signed()
            && !self.owner_agent_id.is_empty()
            && self
                .authority_agent_id
                .eq_ignore_ascii_case(&self.owner_agent_id);

        let eval_delegation = |cached_opt: Option<&GroupCard>,
                               trust_opt: Option<&CachedCardTrust>|
         -> Option<Result<&CardDelegation, DelegationFailure>> {
            if !self.is_signed() || is_owner_self {
                return None;
            }
            let del = self.delegation.as_ref()?;
            let ctx = DelegationContext {
                cached_card: cached_opt,
                cached_trust: trust_opt,
                stub_genesis_owner,
            };
            Some(
                del.verify(self, &ctx, now_ms, revocations, floors)
                    .map(|()| del),
            )
        };

        let Some(cached) = cached else {
            let floor_f = floors
                .get_at(&self.group_id, &self.owner_agent_id, now_ms)
                .unwrap_or(0);
            if !self.is_signed() {
                if floor_f > 0 {
                    return CardVerdict::refused(CardRefusal::Authority, None);
                }
                return CardVerdict::replace(CachedCardTrust::Unsigned);
            }
            if is_owner_self {
                return CardVerdict::replace(CachedCardTrust::OwnerSigned);
            }
            match eval_delegation(None, None) {
                Some(Ok(del)) => return CardVerdict::replace(delegated_trust(del)),
                Some(Err(fail)) if floor_f > 0 => {
                    return CardVerdict::refused(CardRefusal::Delegation, Some(fail));
                }
                None if floor_f > 0 => {
                    return CardVerdict::refused(CardRefusal::Authority, None);
                }
                _ => return CardVerdict::replace(CachedCardTrust::Unproven),
            }
        };

        if !self.group_id.eq_ignore_ascii_case(&cached.group_id) {
            return CardVerdict::stale();
        }

        let in_order = |trust: CachedCardTrust| {
            if self.revision > cached.revision.saturating_add(MAX_CARD_REVISION_STEP) {
                CardVerdict::refused(CardRefusal::RevisionStep, None)
            } else if is_newer(self, cached) {
                CardVerdict::replace(trust)
            } else {
                CardVerdict::stale()
            }
        };

        let cached_owner_floor = if cached.owner_agent_id.is_empty() {
            0
        } else {
            floors
                .get_at(&cached.group_id, &cached.owner_agent_id, now_ms)
                .unwrap_or(0)
        };

        match (self.is_signed(), cached.is_signed()) {
            (false, true) => return CardVerdict::refused(CardRefusal::Authority, None),
            (true, false) => {
                let is_cached_owner = !cached.owner_agent_id.is_empty()
                    && self
                        .authority_agent_id
                        .eq_ignore_ascii_case(&cached.owner_agent_id);
                if is_owner_self && (cached_owner_floor == 0 || is_cached_owner) {
                    return CardVerdict::replace(CachedCardTrust::OwnerSigned);
                }
                let floor_f = floors
                    .get_at(&self.group_id, &self.owner_agent_id, now_ms)
                    .unwrap_or(0)
                    .max(cached_owner_floor);
                match eval_delegation(Some(cached), Some(&CachedCardTrust::Unsigned)) {
                    Some(Ok(del)) => return CardVerdict::replace(delegated_trust(del)),
                    Some(Err(fail)) if floor_f > 0 => {
                        return CardVerdict::refused(CardRefusal::Delegation, Some(fail));
                    }
                    None if floor_f > 0 => {
                        return CardVerdict::refused(CardRefusal::Authority, None);
                    }
                    _ => return CardVerdict::replace(CachedCardTrust::Unproven),
                }
            }
            (false, false) => {
                let floor_f = floors
                    .get_at(&self.group_id, &self.owner_agent_id, now_ms)
                    .unwrap_or(0)
                    .max(cached_owner_floor);
                if floor_f > 0 {
                    return CardVerdict::refused(CardRefusal::Authority, None);
                }
                return in_order(CachedCardTrust::Unsigned);
            }
            (true, true) => {}
        }

        let effective_cached_trust = cached_trust
            .cloned()
            .unwrap_or_else(|| CachedCardTrust::inferred_without_delegation(cached));

        let cached_is_proven = cached.is_signed()
            && cached.is_genesis_proven()
            && matches!(
                effective_cached_trust,
                CachedCardTrust::OwnerSigned | CachedCardTrust::Delegated { .. }
            );
        if cached_is_proven && !self.is_genesis_proven() {
            return CardVerdict::refused(CardRefusal::Authority, None);
        }
        if !cached_is_proven && self.is_genesis_proven() {
            let same_owner = !cached.owner_agent_id.is_empty()
                && !self.owner_agent_id.is_empty()
                && self
                    .owner_agent_id
                    .eq_ignore_ascii_case(&cached.owner_agent_id)
                && matches!(
                    effective_cached_trust,
                    CachedCardTrust::OwnerSigned | CachedCardTrust::Delegated { .. }
                );
            let allows_displacement = !same_owner
                || (self.revision, self.issued_at) >= (cached.revision, cached.issued_at);
            if allows_displacement {
                if is_owner_self {
                    return CardVerdict::replace(CachedCardTrust::OwnerSigned);
                }
                if let Some(Ok(del)) = eval_delegation(None, None) {
                    return CardVerdict::replace(delegated_trust(del));
                }
            }
        }

        let is_same_key = self
            .authority_agent_id
            .eq_ignore_ascii_case(&cached.authority_agent_id)
            && self
                .authority_public_key
                .eq_ignore_ascii_case(&cached.authority_public_key);
        let is_cached_owner = !cached.owner_agent_id.is_empty()
            && self
                .authority_agent_id
                .eq_ignore_ascii_case(&cached.owner_agent_id);

        match &effective_cached_trust {
            CachedCardTrust::OwnerSigned => {
                if is_same_key {
                    return in_order(CachedCardTrust::inferred_without_delegation(self));
                }
                match eval_delegation(Some(cached), Some(&effective_cached_trust)) {
                    Some(Ok(del)) => in_order(delegated_trust(del)),
                    Some(Err(fail)) => CardVerdict::refused(CardRefusal::Delegation, Some(fail)),
                    None => CardVerdict::refused(CardRefusal::Authority, None),
                }
            }
            CachedCardTrust::Delegated {
                delegate,
                granted_at_revision,
                expires_at,
            } => {
                if is_cached_owner {
                    let d1_live = cached_delegation_is_live(
                        cached,
                        delegate,
                        *granted_at_revision,
                        *expires_at,
                        if is_owner_self {
                            self.delegation_floor
                                .filter(|&f| f > 0 && f <= self.revision)
                        } else {
                            None
                        },
                        now_ms,
                        revocations,
                        floors,
                    );
                    let owner_trust = CachedCardTrust::inferred_without_delegation(self);
                    if d1_live {
                        return in_order(owner_trust);
                    }
                    // Owner-reclaim lever (§6.1): unconditional Replace when cached D1 is invalid.
                    return CardVerdict::replace(owner_trust);
                }
                if is_same_key {
                    return match eval_delegation(Some(cached), Some(&effective_cached_trust)) {
                        Some(Ok(del)) => in_order(delegated_trust(del)),
                        Some(Err(fail)) => {
                            CardVerdict::refused(CardRefusal::Delegation, Some(fail))
                        }
                        None => CardVerdict::refused(
                            CardRefusal::Delegation,
                            Some(DelegationFailure::Invalid),
                        ),
                    };
                }
                match eval_delegation(Some(cached), Some(&effective_cached_trust)) {
                    Some(Ok(del)) => in_order(delegated_trust(del)),
                    Some(Err(fail)) => CardVerdict::refused(CardRefusal::Delegation, Some(fail)),
                    None => CardVerdict::refused(CardRefusal::Authority, None),
                }
            }
            CachedCardTrust::Unproven | CachedCardTrust::Unsigned => {
                if is_cached_owner {
                    return CardVerdict::replace(CachedCardTrust::inferred_without_delegation(
                        self,
                    ));
                }
                if is_same_key {
                    if let Some(Ok(del)) =
                        eval_delegation(Some(cached), Some(&effective_cached_trust))
                    {
                        if self.revision > cached.revision.saturating_add(MAX_CARD_REVISION_STEP) {
                            return CardVerdict::refused(CardRefusal::RevisionStep, None);
                        }
                        if (self.revision, self.issued_at) >= (cached.revision, cached.issued_at) {
                            return CardVerdict::replace(delegated_trust(del));
                        }
                        return CardVerdict::stale();
                    }
                    return in_order(CachedCardTrust::Unproven);
                }
                if !self
                    .authority_agent_id
                    .eq_ignore_ascii_case(&cached.authority_agent_id)
                {
                    match eval_delegation(Some(cached), Some(&effective_cached_trust)) {
                        Some(Ok(del)) => return CardVerdict::replace(delegated_trust(del)),
                        Some(Err(fail)) => {
                            return CardVerdict::refused(CardRefusal::Delegation, Some(fail));
                        }
                        None => return CardVerdict::refused(CardRefusal::Authority, None),
                    }
                }
                CardVerdict::refused(CardRefusal::Authority, None)
            }
        }
    }

    fn member_authority_verdict(
        &self,
        cached: Option<&GroupCard>,
        roster_admins: &BTreeSet<String>,
        is_newer: impl Fn(&GroupCard, &GroupCard) -> bool,
    ) -> CardVerdict {
        let Some(cached) = cached else {
            if self.is_signed()
                && roster_contains_case_insensitive(roster_admins, &self.authority_agent_id)
            {
                return CardVerdict::replace(CachedCardTrust::inferred_without_delegation(self));
            }
            return CardVerdict::refused(CardRefusal::Authority, None);
        };
        if !self.group_id.eq_ignore_ascii_case(&cached.group_id) {
            return CardVerdict::stale();
        }
        let in_order = || {
            if self.revision > cached.revision.saturating_add(MAX_CARD_REVISION_STEP) {
                CardVerdict::refused(CardRefusal::RevisionStep, None)
            } else if is_newer(self, cached) {
                CardVerdict::replace(CachedCardTrust::inferred_without_delegation(self))
            } else {
                CardVerdict::stale()
            }
        };
        match (self.is_signed(), cached.is_signed()) {
            (false, true) => return CardVerdict::refused(CardRefusal::Authority, None),
            (true, false) => {
                return CardVerdict::replace(CachedCardTrust::inferred_without_delegation(self));
            }
            (false, false) => return in_order(),
            (true, true) => {}
        }
        if self
            .authority_agent_id
            .eq_ignore_ascii_case(&cached.authority_agent_id)
            && self
                .authority_public_key
                .eq_ignore_ascii_case(&cached.authority_public_key)
        {
            return in_order();
        }
        let signer_in_roster =
            roster_contains_case_insensitive(roster_admins, &self.authority_agent_id);
        let cached_in_roster =
            roster_contains_case_insensitive(roster_admins, &cached.authority_agent_id);
        match (signer_in_roster, cached_in_roster) {
            (true, true) => return in_order(),
            (true, false) => {
                return CardVerdict::replace(CachedCardTrust::inferred_without_delegation(self));
            }
            (false, true) => return CardVerdict::refused(CardRefusal::Authority, None),
            (false, false) => {}
        }
        if !cached.owner_agent_id.is_empty()
            && self
                .authority_agent_id
                .eq_ignore_ascii_case(&cached.owner_agent_id)
        {
            return CardVerdict::replace(CachedCardTrust::inferred_without_delegation(self));
        }
        CardVerdict::refused(CardRefusal::Authority, None)
    }

    fn non_member_withdrawal_verdict(
        &self,
        cached: Option<&GroupCard>,
        cached_trust: Option<&CachedCardTrust>,
        now_ms: u64,
        revocations: &RevocationSet,
        floors: &DelegationFloorRegister,
        is_newer: impl Fn(&GroupCard, &GroupCard) -> bool,
    ) -> CardVerdict {
        let is_owner_self = self.is_signed()
            && !self.owner_agent_id.is_empty()
            && self
                .authority_agent_id
                .eq_ignore_ascii_case(&self.owner_agent_id);

        let Some(cached) = cached else {
            if self.is_signed() && !is_owner_self {
                let floor_f = floors
                    .get_at(&self.group_id, &self.owner_agent_id, now_ms)
                    .unwrap_or(0);
                if floor_f > 0 || self.delegation.is_some() {
                    return CardVerdict::refused(CardRefusal::Authority, None);
                }
            }
            return CardVerdict::replace_without_trust();
        };

        if !self.group_id.eq_ignore_ascii_case(&cached.group_id) {
            return CardVerdict::stale();
        }

        let in_order = || {
            if self.revision > cached.revision.saturating_add(MAX_CARD_REVISION_STEP) {
                CardVerdict::refused(CardRefusal::RevisionStep, None)
            } else if is_newer(self, cached) {
                CardVerdict::replace_without_trust()
            } else {
                CardVerdict::stale()
            }
        };

        match (self.is_signed(), cached.is_signed()) {
            (false, true) => return CardVerdict::refused(CardRefusal::Authority, None),
            (true, false) => return CardVerdict::replace_without_trust(),
            (false, false) => return in_order(),
            (true, true) => {}
        }

        let effective_cached_trust = cached_trust
            .cloned()
            .unwrap_or_else(|| CachedCardTrust::inferred_without_delegation(cached));
        let is_same_key = self
            .authority_agent_id
            .eq_ignore_ascii_case(&cached.authority_agent_id)
            && self
                .authority_public_key
                .eq_ignore_ascii_case(&cached.authority_public_key);
        let is_cached_owner = !cached.owner_agent_id.is_empty()
            && self
                .authority_agent_id
                .eq_ignore_ascii_case(&cached.owner_agent_id);

        match &effective_cached_trust {
            CachedCardTrust::OwnerSigned => {
                if is_same_key || is_cached_owner {
                    in_order()
                } else {
                    CardVerdict::refused(CardRefusal::Authority, None)
                }
            }
            CachedCardTrust::Delegated {
                delegate,
                granted_at_revision,
                expires_at,
            } => {
                if is_cached_owner {
                    let d1_live = cached_delegation_is_live(
                        cached,
                        delegate,
                        *granted_at_revision,
                        *expires_at,
                        if is_owner_self {
                            self.delegation_floor
                                .filter(|&f| f > 0 && f <= self.revision)
                        } else {
                            None
                        },
                        now_ms,
                        revocations,
                        floors,
                    );
                    if d1_live {
                        in_order()
                    } else {
                        CardVerdict::replace_without_trust()
                    }
                } else {
                    CardVerdict::refused(CardRefusal::Authority, None)
                }
            }
            CachedCardTrust::Unproven => {
                if is_cached_owner {
                    CardVerdict::replace_without_trust()
                } else {
                    CardVerdict::refused(CardRefusal::Authority, None)
                }
            }
            CachedCardTrust::Unsigned => CardVerdict::replace_without_trust(),
        }
    }
}

fn delegated_trust(del: &CardDelegation) -> CachedCardTrust {
    CachedCardTrust::Delegated {
        delegate: del.delegate_agent_id.clone(),
        granted_at_revision: del.granted_at_revision,
        expires_at: del.expires_at,
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn cached_delegation_is_live(
    cached: &GroupCard,
    delegate: &str,
    granted_at_revision: u64,
    expires_at: u64,
    incoming_owner_floor: Option<u64>,
    now_ms: u64,
    revocations: &RevocationSet,
    floors: &DelegationFloorRegister,
) -> bool {
    if now_ms >= expires_at {
        return false;
    }
    let reg_floor = floors
        .get_at(&cached.group_id, &cached.owner_agent_id, now_ms)
        .unwrap_or(0);
    let effective_floor = reg_floor.max(incoming_owner_floor.unwrap_or(0));
    if granted_at_revision < effective_floor {
        return false;
    }
    if is_agent_hex_revoked(revocations, delegate)
        || is_agent_hex_revoked(revocations, &cached.owner_agent_id)
    {
        return false;
    }
    true
}

fn roster_contains_case_insensitive(roster_admins: &BTreeSet<String>, id: &str) -> bool {
    roster_admins.contains(id) || roster_admins.iter().any(|a| a.eq_ignore_ascii_case(id))
}

fn is_agent_hex_revoked(revocations: &RevocationSet, hex_id: &str) -> bool {
    let Ok(bytes) = hex::decode(hex_id) else {
        return false;
    };
    if bytes.len() != RAW_ID_BYTES {
        return false;
    }
    let mut arr = [0u8; RAW_ID_BYTES];
    arr.copy_from_slice(&bytes);
    revocations.is_agent_revoked(&AgentId(arr))
}

fn decode_lowercase_hex_exact(s: &str, expected_raw_len: usize) -> Option<Vec<u8>> {
    if s.len() != expected_raw_len * 2 {
        return None;
    }
    if !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let raw = hex::decode(s).ok()?;
    (raw.len() == expected_raw_len).then_some(raw)
}

fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    buf.extend_from_slice(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::groups::policy::{
        GroupAdmission, GroupConfidentiality, GroupDiscoverability, GroupReadAccess,
        GroupWriteAccess,
    };

    fn sample_summary() -> GroupPolicySummary {
        GroupPolicySummary {
            discoverability: GroupDiscoverability::PublicDirectory,
            admission: GroupAdmission::RequestAccess,
            confidentiality: GroupConfidentiality::MlsEncrypted,
            read_access: GroupReadAccess::MembersOnly,
            write_access: GroupWriteAccess::MembersOnly,
        }
    }

    fn sample_card() -> GroupCard {
        GroupCard {
            group_id: "abcd".repeat(16),
            name: "Test".into(),
            description: "desc".into(),
            avatar_url: None,
            banner_url: None,
            tags: vec!["rust".into()],
            policy_summary: sample_summary(),
            owner_agent_id: "ff".repeat(32),
            admin_count: 1,
            member_count: 5,
            created_at: 0,
            updated_at: 0,
            request_access_enabled: true,
            metadata_topic: None,
            revision: 1,
            state_hash: "sh-1".into(),
            prev_state_hash: None,
            issued_at: 100,
            expires_at: 200,
            authority_agent_id: String::new(),
            authority_public_key: String::new(),
            withdrawn: false,
            signature: String::new(),
            delegation: None,
            delegation_floor: None,
            creation_nonce: None,
        }
    }

    #[test]
    fn card_roundtrip() {
        let c = sample_card();
        let json = serde_json::to_string(&c).unwrap();
        let c2: GroupCard = serde_json::from_str(&json).unwrap();
        assert_eq!(c, c2);
    }

    #[test]
    fn card_sign_and_verify_roundtrip() {
        let kp = AgentKeypair::generate().unwrap();
        let mut c = sample_card();
        c.sign(&kp).unwrap();
        assert!(!c.signature.is_empty());
        c.verify_signature().unwrap();
    }

    #[test]
    fn card_signature_detects_tamper() {
        let kp = AgentKeypair::generate().unwrap();
        let mut c = sample_card();
        c.sign(&kp).unwrap();

        let mut bad = c.clone();
        bad.name = "Tampered".into();
        assert!(bad.verify_signature().is_err());

        let mut bad = c.clone();
        bad.revision = 999;
        assert!(bad.verify_signature().is_err());

        let mut bad = c.clone();
        bad.withdrawn = true;
        assert!(bad.verify_signature().is_err());
    }

    #[test]
    fn card_signature_rejects_wrong_authority() {
        let kp1 = AgentKeypair::generate().unwrap();
        let kp2 = AgentKeypair::generate().unwrap();
        let mut c = sample_card();
        c.sign(&kp1).unwrap();
        c.authority_agent_id = hex::encode(kp2.agent_id().as_bytes());
        assert!(c.verify_signature().is_err());
    }

    #[test]
    fn supersedes_by_revision() {
        let kp = AgentKeypair::generate().unwrap();
        let mut lo = sample_card();
        lo.revision = 1;
        lo.sign(&kp).unwrap();
        let mut hi = sample_card();
        hi.revision = 2;
        hi.sign(&kp).unwrap();
        assert!(hi.supersedes(&lo));
        assert!(!lo.supersedes(&hi));
    }

    #[test]
    fn supersedes_by_issued_at_on_revision_tie() {
        let kp = AgentKeypair::generate().unwrap();
        let mut a = sample_card();
        a.revision = 1;
        a.issued_at = 100;
        a.sign(&kp).unwrap();
        let mut b = sample_card();
        b.revision = 1;
        b.issued_at = 200;
        b.sign(&kp).unwrap();
        assert!(b.supersedes(&a));
        assert!(!a.supersedes(&b));
    }

    #[test]
    fn supersedes_requires_same_group_id() {
        let kp = AgentKeypair::generate().unwrap();
        let mut a = sample_card();
        a.revision = 1;
        a.sign(&kp).unwrap();
        let mut b = sample_card();
        b.revision = 2;
        b.group_id = "different".into();
        b.sign(&kp).unwrap();
        assert!(!b.supersedes(&a));
    }

    #[test]
    fn unsigned_card_verify_fails() {
        let c = sample_card();
        assert!(c.verify_signature().is_err());
    }

    #[test]
    fn metadata_topic_is_bound_in_v2_signature() {
        let kp = AgentKeypair::generate().unwrap();
        let mut c = sample_card();
        c.metadata_topic = Some("x0x.group.test.meta".into());
        c.sign(&kp).unwrap();
        c.verify_signature().unwrap();

        let mut bad = c.clone();
        bad.metadata_topic = Some("x0x.group.evil.meta".into());
        assert!(bad.verify_signature().is_err());
    }

    #[test]
    fn legacy_card_without_metadata_topic_still_verifies() {
        let kp = AgentKeypair::generate().unwrap();
        let mut c = sample_card();
        c.authority_agent_id = hex::encode(kp.agent_id().as_bytes());
        c.authority_public_key = hex::encode(kp.public_key().as_bytes());
        let sig = sign_with_ml_dsa(kp.secret_key(), &c.signable_bytes_legacy()).unwrap();
        c.signature = hex::encode(sig.as_bytes());
        c.verify_signature().unwrap();
    }

    const TEST_NOW_MS: u64 = 1_700_000_000_000;

    fn agent_hex(kp: &AgentKeypair) -> String {
        hex::encode(kp.agent_id().as_bytes())
    }

    fn card_for(
        group_id: &str,
        owner_id: &str,
        revision: u64,
        issued_at: u64,
        signer: &AgentKeypair,
        delegation: Option<CardDelegation>,
        delegation_floor: Option<u64>,
    ) -> GroupCard {
        let mut c = sample_card();
        c.group_id = group_id.to_string();
        c.owner_agent_id = owner_id.to_string();
        c.revision = revision;
        c.issued_at = issued_at;
        c.expires_at = issued_at.saturating_add(86_400_000);
        c.delegation = delegation;
        c.delegation_floor = delegation_floor;
        c.sign(signer).unwrap();
        c
    }

    fn revoke_agent_set(kp: &AgentKeypair) -> RevocationSet {
        use crate::revocation::{RevocationRecord, RevokedSubject};
        let rec = RevocationRecord::sign(
            RevokedSubject::Agent(kp.agent_id()),
            kp.public_key(),
            kp.secret_key(),
            1_000,
            None,
        )
        .unwrap();
        let mut set = RevocationSet::new();
        set.verify_and_insert(rec, None).unwrap();
        set
    }

    #[test]
    fn owner_offline_delegation_canonical_bytes_golden_vector_and_domain() {
        assert_eq!(CARD_DELEGATION_DOMAIN, b"x0x.group.card-delegation.v1\0");
        let group_raw = [0x1au8; 32];
        let owner_raw = [0x2bu8; 32];
        let owner_pk_raw = [0x3cu8; ML_DSA_65_PUBLIC_KEY_BYTES];
        let delegate_raw = [0x4du8; 32];
        let granted_at_revision: u64 = 0x0102_0304_0506_0708;
        let issued_at: u64 = 0x1112_1314_1516_1718;
        let expires_at: u64 = 0x2122_2324_2526_2728;

        let del = CardDelegation {
            version: CARD_DELEGATION_VERSION,
            group_id: hex::encode(group_raw),
            owner_agent_id: hex::encode(owner_raw),
            owner_public_key: hex::encode(owner_pk_raw),
            delegate_agent_id: hex::encode(delegate_raw),
            granted_at_revision,
            issued_at,
            expires_at,
            signature: "00".repeat(ML_DSA_65_SIGNATURE_BYTES),
        };

        let mut expected = Vec::new();
        expected.extend_from_slice(b"x0x.group.card-delegation.v1\0");
        expected.push(1u8);
        expected.extend_from_slice(&(32u32).to_le_bytes());
        expected.extend_from_slice(&group_raw);
        expected.extend_from_slice(&(32u32).to_le_bytes());
        expected.extend_from_slice(&owner_raw);
        expected.extend_from_slice(&(ML_DSA_65_PUBLIC_KEY_BYTES as u32).to_le_bytes());
        expected.extend_from_slice(&owner_pk_raw);
        expected.extend_from_slice(&(32u32).to_le_bytes());
        expected.extend_from_slice(&delegate_raw);
        expected.extend_from_slice(&granted_at_revision.to_le_bytes());
        expected.extend_from_slice(&issued_at.to_le_bytes());
        expected.extend_from_slice(&expires_at.to_le_bytes());

        assert_eq!(del.canonical_bytes().unwrap(), expected);

        let mut bad_ver = del.clone();
        bad_ver.version = 2;
        assert_eq!(bad_ver.canonical_bytes(), Err(DelegationFailure::Invalid));

        let mut upper = del.clone();
        upper.group_id = upper.group_id.to_ascii_uppercase();
        assert_eq!(upper.canonical_bytes(), Err(DelegationFailure::Invalid));

        let mut short_pk = del.clone();
        short_pk.owner_public_key = "33".repeat(32);
        assert_eq!(short_pk.canonical_bytes(), Err(DelegationFailure::Invalid));

        let c = sample_card();
        let mut expected_v3 = c.signable_bytes();
        expected_v3.push(0x01);
        expected_v3.extend_from_slice(&42u64.to_le_bytes());
        assert_eq!(c.signable_bytes_v3(42), expected_v3);
    }

    #[test]
    fn owner_offline_delegation_time_expiry_skew_and_max_validity_boundaries() {
        let owner = AgentKeypair::generate().unwrap();
        let admin = AgentKeypair::generate().unwrap();
        let gid = "aa".repeat(32);
        let owner_hex = agent_hex(&owner);
        let admin_hex = agent_hex(&admin);
        let revocations = RevocationSet::new();
        let floors = DelegationFloorRegister::default();
        let ctx = DelegationContext::default();

        let del = CardDelegation::mint(
            &owner,
            &gid,
            &admin_hex,
            2,
            TEST_NOW_MS,
            DEFAULT_DELEGATION_VALIDITY_MS,
        )
        .unwrap();
        let card = card_for(
            &gid,
            &owner_hex,
            3,
            TEST_NOW_MS,
            &admin,
            Some(del.clone()),
            None,
        );

        assert_eq!(
            del.verify(&card, &ctx, del.expires_at - 1, &revocations, &floors),
            Ok(())
        );
        assert_eq!(
            del.verify(&card, &ctx, del.expires_at, &revocations, &floors),
            Err(DelegationFailure::Expired)
        );

        let skewed_ok = CardDelegation::mint(
            &owner,
            &gid,
            &admin_hex,
            2,
            TEST_NOW_MS + MAX_CLOCK_SKEW_MS,
            DEFAULT_DELEGATION_VALIDITY_MS,
        )
        .unwrap();
        assert_eq!(
            skewed_ok.verify(&card, &ctx, TEST_NOW_MS, &revocations, &floors),
            Ok(())
        );

        let skewed_bad = CardDelegation::mint(
            &owner,
            &gid,
            &admin_hex,
            2,
            TEST_NOW_MS + MAX_CLOCK_SKEW_MS + 1,
            DEFAULT_DELEGATION_VALIDITY_MS,
        )
        .unwrap();
        assert_eq!(
            skewed_bad.verify(&card, &ctx, TEST_NOW_MS, &revocations, &floors),
            Err(DelegationFailure::Invalid)
        );

        let max_ok = CardDelegation::mint(
            &owner,
            &gid,
            &admin_hex,
            2,
            TEST_NOW_MS,
            MAX_DELEGATION_VALIDITY_MS,
        )
        .unwrap();
        assert_eq!(
            max_ok.verify(&card, &ctx, TEST_NOW_MS, &revocations, &floors),
            Ok(())
        );
        assert!(CardDelegation::mint(
            &owner,
            &gid,
            &admin_hex,
            2,
            TEST_NOW_MS,
            MAX_DELEGATION_VALIDITY_MS + 1,
        )
        .is_err());

        let mut over_now_horizon = max_ok.clone();
        over_now_horizon.issued_at = TEST_NOW_MS + 1;
        over_now_horizon.expires_at = TEST_NOW_MS + MAX_DELEGATION_VALIDITY_MS + 1;
        let sig = sign_with_ml_dsa(
            owner.secret_key(),
            &over_now_horizon.canonical_bytes().unwrap(),
        )
        .unwrap();
        over_now_horizon.signature = hex::encode(sig.as_bytes());
        assert_eq!(
            over_now_horizon.verify(&card, &ctx, TEST_NOW_MS, &revocations, &floors),
            Err(DelegationFailure::Invalid)
        );

        let mut over_span = max_ok.clone();
        over_span.issued_at = TEST_NOW_MS - 10_000;
        over_span.expires_at = over_span.issued_at + MAX_DELEGATION_VALIDITY_MS + 1;
        let sig =
            sign_with_ml_dsa(owner.secret_key(), &over_span.canonical_bytes().unwrap()).unwrap();
        over_span.signature = hex::encode(sig.as_bytes());
        assert_eq!(
            over_span.verify(&card, &ctx, TEST_NOW_MS, &revocations, &floors),
            Err(DelegationFailure::Invalid)
        );

        let mut inverted = del.clone();
        inverted.expires_at = inverted.issued_at;
        assert_eq!(
            inverted.verify(&card, &ctx, TEST_NOW_MS, &revocations, &floors),
            Err(DelegationFailure::Invalid)
        );
    }

    #[test]
    fn owner_offline_delegation_revision_cross_group_wrong_owner_and_axis_exclusion() {
        let owner = AgentKeypair::generate().unwrap();
        let other_owner = AgentKeypair::generate().unwrap();
        let admin = AgentKeypair::generate().unwrap();
        let gid1 = "11".repeat(32);
        let gid2 = "22".repeat(32);
        let owner_hex = agent_hex(&owner);
        let admin_hex = agent_hex(&admin);
        let revocations = RevocationSet::new();
        let floors = DelegationFloorRegister::default();
        let ctx = DelegationContext::default();

        assert!(CardDelegation::mint(
            &owner,
            &gid1,
            &owner_hex,
            2,
            TEST_NOW_MS,
            DEFAULT_DELEGATION_VALIDITY_MS,
        )
        .is_err());

        let del = CardDelegation::mint(
            &owner,
            &gid1,
            &admin_hex,
            5,
            TEST_NOW_MS,
            DEFAULT_DELEGATION_VALIDITY_MS,
        )
        .unwrap();

        let backdated_card = card_for(
            &gid1,
            &owner_hex,
            4,
            TEST_NOW_MS,
            &admin,
            Some(del.clone()),
            None,
        );
        assert_eq!(
            del.verify(&backdated_card, &ctx, TEST_NOW_MS, &revocations, &floors),
            Err(DelegationFailure::Invalid)
        );

        let cross_group_card = card_for(
            &gid2,
            &owner_hex,
            5,
            TEST_NOW_MS,
            &admin,
            Some(del.clone()),
            None,
        );
        assert_eq!(
            del.verify(&cross_group_card, &ctx, TEST_NOW_MS, &revocations, &floors),
            Err(DelegationFailure::Invalid)
        );

        let wrong_owner_del = CardDelegation::mint(
            &other_owner,
            &gid1,
            &admin_hex,
            5,
            TEST_NOW_MS,
            DEFAULT_DELEGATION_VALIDITY_MS,
        )
        .unwrap();
        let good_card = card_for(
            &gid1,
            &owner_hex,
            5,
            TEST_NOW_MS,
            &admin,
            Some(del.clone()),
            None,
        );
        assert_eq!(
            wrong_owner_del.verify(&good_card, &ctx, TEST_NOW_MS, &revocations, &floors),
            Err(DelegationFailure::Invalid)
        );

        let mut swapped_pk = del.clone();
        swapped_pk.owner_public_key = hex::encode(other_owner.public_key().as_bytes());
        let sig = sign_with_ml_dsa(
            other_owner.secret_key(),
            &swapped_pk.canonical_bytes().unwrap(),
        )
        .unwrap();
        swapped_pk.signature = hex::encode(sig.as_bytes());
        assert_eq!(
            swapped_pk.verify(&good_card, &ctx, TEST_NOW_MS, &revocations, &floors),
            Err(DelegationFailure::Invalid)
        );

        let mut upper_card = good_card.clone();
        upper_card.group_id = upper_card.group_id.to_ascii_uppercase();
        upper_card.owner_agent_id = upper_card.owner_agent_id.to_ascii_uppercase();
        upper_card.authority_agent_id = upper_card.authority_agent_id.to_ascii_uppercase();
        assert_eq!(
            del.verify(&upper_card, &ctx, TEST_NOW_MS, &revocations, &floors),
            Ok(())
        );

        let mut owner_cert_card = good_card.clone();
        owner_cert_card.policy_summary.admission =
            GroupAdmission::OwnerCertified(crate::identity::UserId([0x99; 32]));
        assert_eq!(
            del.verify(&owner_cert_card, &ctx, TEST_NOW_MS, &revocations, &floors),
            Err(DelegationFailure::Invalid)
        );
    }

    #[test]
    fn owner_offline_delegation_decision_table_all_rows() {
        let owner = AgentKeypair::generate().unwrap();
        let admin1 = AgentKeypair::generate().unwrap();
        let admin2 = AgentKeypair::generate().unwrap();
        let stranger = AgentKeypair::generate().unwrap();
        let gid = "ab".repeat(32);
        let owner_hex = agent_hex(&owner);
        let admin1_hex = agent_hex(&admin1);
        let admin2_hex = agent_hex(&admin2);
        let revocations = RevocationSet::new();
        let empty_floors = DelegationFloorRegister::default();

        let del1 = CardDelegation::mint(
            &owner,
            &gid,
            &admin1_hex,
            2,
            TEST_NOW_MS,
            DEFAULT_DELEGATION_VALIDITY_MS,
        )
        .unwrap();
        let del2 = CardDelegation::mint(
            &owner,
            &gid,
            &admin2_hex,
            2,
            TEST_NOW_MS,
            DEFAULT_DELEGATION_VALIDITY_MS,
        )
        .unwrap();
        let del1_high = CardDelegation::mint(
            &owner,
            &gid,
            &admin1_hex,
            10,
            TEST_NOW_MS,
            DEFAULT_DELEGATION_VALIDITY_MS,
        )
        .unwrap();

        let owner_r2 = card_for(&gid, &owner_hex, 2, TEST_NOW_MS, &owner, None, None);
        let owner_r3 = card_for(&gid, &owner_hex, 3, TEST_NOW_MS + 1, &owner, None, None);
        let a1_unproven_r2 = card_for(&gid, &owner_hex, 2, TEST_NOW_MS, &admin1, None, None);
        let a1_del_r3 = card_for(
            &gid,
            &owner_hex,
            3,
            TEST_NOW_MS + 1,
            &admin1,
            Some(del1.clone()),
            None,
        );
        let a1_del_r4 = card_for(
            &gid,
            &owner_hex,
            4,
            TEST_NOW_MS + 2,
            &admin1,
            Some(del1.clone()),
            None,
        );
        let a2_del_r4 = card_for(
            &gid,
            &owner_hex,
            4,
            TEST_NOW_MS + 2,
            &admin2,
            Some(del2.clone()),
            None,
        );
        let stranger_r4 = card_for(&gid, &owner_hex, 4, TEST_NOW_MS + 2, &stranger, None, None);
        let mut unsigned_r1 = sample_card();
        unsigned_r1.group_id = gid.clone();
        unsigned_r1.owner_agent_id = owner_hex.clone();

        // Row 1: none, authority == owner or F == 0
        let v = owner_r2.replacement_verdict_with_delegation(
            None,
            None,
            None,
            TEST_NOW_MS,
            &revocations,
            &empty_floors,
        );
        assert_eq!(v.replacement, CardReplacement::Replace);
        assert_eq!(v.admitted_trust, Some(CachedCardTrust::OwnerSigned));

        let v = a1_unproven_r2.replacement_verdict_with_delegation(
            None,
            None,
            None,
            TEST_NOW_MS,
            &revocations,
            &empty_floors,
        );
        assert_eq!(v.replacement, CardReplacement::Replace);
        assert_eq!(v.admitted_trust, Some(CachedCardTrust::Unproven));

        let v = unsigned_r1.replacement_verdict_with_delegation(
            None,
            None,
            None,
            TEST_NOW_MS,
            &revocations,
            &empty_floors,
        );
        assert_eq!(v.replacement, CardReplacement::Replace);
        assert_eq!(v.admitted_trust, Some(CachedCardTrust::Unsigned));

        let v = a1_del_r3.replacement_verdict_with_delegation(
            None,
            None,
            None,
            TEST_NOW_MS,
            &revocations,
            &empty_floors,
        );
        assert_eq!(v.replacement, CardReplacement::Replace);
        assert!(matches!(
            v.admitted_trust,
            Some(CachedCardTrust::Delegated { .. })
        ));

        // Rows 2 & 3: none, authority != owner, F > 0
        let mut floors_5 = DelegationFloorRegister::default();
        floors_5.record(&gid, &owner_hex, 5, TEST_NOW_MS, |_, _| true);
        let a1_high_r10 = card_for(
            &gid,
            &owner_hex,
            10,
            TEST_NOW_MS,
            &admin1,
            Some(del1_high),
            None,
        );
        let v = a1_high_r10.replacement_verdict_with_delegation(
            None,
            None,
            None,
            TEST_NOW_MS,
            &revocations,
            &floors_5,
        );
        assert_eq!(v.replacement, CardReplacement::Replace);
        assert!(matches!(
            v.admitted_trust,
            Some(CachedCardTrust::Delegated { .. })
        ));

        let v = a1_del_r3.replacement_verdict_with_delegation(
            None,
            None,
            None,
            TEST_NOW_MS,
            &revocations,
            &floors_5,
        );
        assert_eq!(
            v.replacement,
            CardReplacement::Refused(CardRefusal::Delegation)
        );
        assert_eq!(v.conflict_detail(), "delegation_floored");

        let v = a1_unproven_r2.replacement_verdict_with_delegation(
            None,
            None,
            None,
            TEST_NOW_MS,
            &revocations,
            &floors_5,
        );
        assert_eq!(
            v.replacement,
            CardReplacement::Refused(CardRefusal::Authority)
        );
        assert_eq!(v.conflict_detail(), "authority_unknown");

        // Owner still bootstraps under F > 0
        let v = owner_r2.replacement_verdict_with_delegation(
            None,
            None,
            None,
            TEST_NOW_MS,
            &revocations,
            &floors_5,
        );
        assert_eq!(v.replacement, CardReplacement::Replace);
        assert_eq!(v.admitted_trust, Some(CachedCardTrust::OwnerSigned));

        // Rows 4-6: OwnerSigned cached
        let owner_trust = CachedCardTrust::OwnerSigned;
        let v = owner_r3.replacement_verdict_with_delegation(
            Some(&owner_r2),
            Some(&owner_trust),
            None,
            TEST_NOW_MS,
            &revocations,
            &empty_floors,
        );
        assert_eq!(v.replacement, CardReplacement::Replace);
        assert_eq!(v.admitted_trust, Some(CachedCardTrust::OwnerSigned));

        let v = owner_r2.replacement_verdict_with_delegation(
            Some(&owner_r3),
            Some(&owner_trust),
            None,
            TEST_NOW_MS,
            &revocations,
            &empty_floors,
        );
        assert_eq!(v.replacement, CardReplacement::Stale);

        let v = a1_del_r3.replacement_verdict_with_delegation(
            Some(&owner_r2),
            Some(&owner_trust),
            None,
            TEST_NOW_MS,
            &revocations,
            &empty_floors,
        );
        assert_eq!(v.replacement, CardReplacement::Replace);
        assert!(matches!(
            v.admitted_trust,
            Some(CachedCardTrust::Delegated { .. })
        ));

        let v = a1_del_r3.replacement_verdict_with_delegation(
            Some(&owner_r3),
            Some(&owner_trust),
            None,
            TEST_NOW_MS,
            &revocations,
            &empty_floors,
        );
        assert_eq!(v.replacement, CardReplacement::Stale);

        let v = stranger_r4.replacement_verdict_with_delegation(
            Some(&owner_r2),
            Some(&owner_trust),
            None,
            TEST_NOW_MS,
            &revocations,
            &empty_floors,
        );
        assert_eq!(
            v.replacement,
            CardReplacement::Refused(CardRefusal::Authority)
        );

        // Rows 7-12: Delegated(D1) cached
        let d1_trust = CachedCardTrust::Delegated {
            delegate: admin1_hex.clone(),
            granted_at_revision: del1.granted_at_revision,
            expires_at: del1.expires_at,
        };
        // Row 7: owner vs live D1 => in_order
        let v = owner_r2.replacement_verdict_with_delegation(
            Some(&a1_del_r3),
            Some(&d1_trust),
            None,
            TEST_NOW_MS,
            &revocations,
            &empty_floors,
        );
        assert_eq!(v.replacement, CardReplacement::Stale);
        let owner_r5 = card_for(&gid, &owner_hex, 5, TEST_NOW_MS + 5, &owner, None, None);
        let v = owner_r5.replacement_verdict_with_delegation(
            Some(&a1_del_r3),
            Some(&d1_trust),
            None,
            TEST_NOW_MS,
            &revocations,
            &empty_floors,
        );
        assert_eq!(v.replacement, CardReplacement::Replace);
        assert_eq!(v.admitted_trust, Some(CachedCardTrust::OwnerSigned));

        // Row 8: owner vs invalid D1 (floored / expired / revoked) => unconditional Replace bypassing rev & step
        let inflated_a1 = card_for(
            &gid,
            &owner_hex,
            3 + MAX_CARD_REVISION_STEP * 4,
            TEST_NOW_MS + 10,
            &admin1,
            Some(del1.clone()),
            None,
        );
        let owner_floored_r5 =
            card_for(&gid, &owner_hex, 5, TEST_NOW_MS + 11, &owner, None, Some(5));
        let v = owner_floored_r5.replacement_verdict_with_delegation(
            Some(&inflated_a1),
            Some(&d1_trust),
            None,
            TEST_NOW_MS,
            &revocations,
            &empty_floors,
        );
        assert_eq!(v.replacement, CardReplacement::Replace);
        assert_eq!(v.admitted_trust, Some(CachedCardTrust::OwnerSigned));

        // Expired D1 also allows owner reclaim without floor
        let v = owner_r2.replacement_verdict_with_delegation(
            Some(&inflated_a1),
            Some(&d1_trust),
            None,
            del1.expires_at,
            &revocations,
            &empty_floors,
        );
        assert_eq!(v.replacement, CardReplacement::Replace);

        // u64::MAX ceiling still applies
        let mut owner_max = owner_r5.clone();
        owner_max.revision = u64::MAX;
        let v = owner_max.replacement_verdict_with_delegation(
            Some(&inflated_a1),
            Some(&d1_trust),
            None,
            del1.expires_at,
            &revocations,
            &empty_floors,
        );
        assert_eq!(
            v.replacement,
            CardReplacement::Refused(CardRefusal::RevisionCeiling)
        );

        // Row 9: D1 same key with valid D => in_order
        let v = a1_del_r4.replacement_verdict_with_delegation(
            Some(&a1_del_r3),
            Some(&d1_trust),
            None,
            TEST_NOW_MS,
            &revocations,
            &empty_floors,
        );
        assert_eq!(v.replacement, CardReplacement::Replace);
        let v = a1_del_r3.replacement_verdict_with_delegation(
            Some(&a1_del_r4),
            Some(&d1_trust),
            None,
            TEST_NOW_MS,
            &revocations,
            &empty_floors,
        );
        assert_eq!(v.replacement, CardReplacement::Stale);

        // Row 10: D1 same key without D => Refused(Delegation)
        let a1_no_del_r5 = card_for(&gid, &owner_hex, 5, TEST_NOW_MS + 5, &admin1, None, None);
        let v = a1_no_del_r5.replacement_verdict_with_delegation(
            Some(&a1_del_r3),
            Some(&d1_trust),
            None,
            TEST_NOW_MS,
            &revocations,
            &empty_floors,
        );
        assert_eq!(
            v.replacement,
            CardReplacement::Refused(CardRefusal::Delegation)
        );

        // Row 11: D2 != D1 with valid D => in_order
        let v = a2_del_r4.replacement_verdict_with_delegation(
            Some(&a1_del_r3),
            Some(&d1_trust),
            None,
            TEST_NOW_MS,
            &revocations,
            &empty_floors,
        );
        assert_eq!(v.replacement, CardReplacement::Replace);
        assert!(
            matches!(v.admitted_trust, Some(CachedCardTrust::Delegated { ref delegate, .. }) if delegate == &admin2_hex)
        );

        // Row 12: unproven signer vs Delegated(D1) => Refused(Authority)
        let v = stranger_r4.replacement_verdict_with_delegation(
            Some(&a1_del_r3),
            Some(&d1_trust),
            None,
            TEST_NOW_MS,
            &revocations,
            &empty_floors,
        );
        assert_eq!(
            v.replacement,
            CardReplacement::Refused(CardRefusal::Authority)
        );

        // Rows 13-16: Unproven cached
        let unproven_trust = CachedCardTrust::Unproven;
        let a1_unproven_r3 = card_for(&gid, &owner_hex, 3, TEST_NOW_MS + 1, &admin1, None, None);
        // Row 13: same key, no D => in_order
        let v = a1_unproven_r3.replacement_verdict_with_delegation(
            Some(&a1_unproven_r2),
            Some(&unproven_trust),
            None,
            TEST_NOW_MS,
            &revocations,
            &empty_floors,
        );
        assert_eq!(v.replacement, CardReplacement::Replace);
        assert_eq!(v.admitted_trust, Some(CachedCardTrust::Unproven));

        // Row 14: same key, valid D => >= cached upgrades to Delegated; lower is Stale (never Replace)
        let a1_del_same_r3 = card_for(
            &gid,
            &owner_hex,
            3,
            TEST_NOW_MS + 1,
            &admin1,
            Some(del1.clone()),
            None,
        );
        let v = a1_del_same_r3.replacement_verdict_with_delegation(
            Some(&a1_unproven_r3),
            Some(&unproven_trust),
            None,
            TEST_NOW_MS,
            &revocations,
            &empty_floors,
        );
        assert_eq!(v.replacement, CardReplacement::Replace);
        assert!(matches!(
            v.admitted_trust,
            Some(CachedCardTrust::Delegated { .. })
        ));

        let a1_del_lower_r2 = card_for(
            &gid,
            &owner_hex,
            2,
            TEST_NOW_MS,
            &admin1,
            Some(del1.clone()),
            None,
        );
        let v = a1_del_lower_r2.replacement_verdict_with_delegation(
            Some(&a1_unproven_r3),
            Some(&unproven_trust),
            None,
            TEST_NOW_MS,
            &revocations,
            &empty_floors,
        );
        assert_eq!(v.replacement, CardReplacement::Stale);

        // Row 15: owner named in cached Unproven => Replace
        let v = owner_r2.replacement_verdict_with_delegation(
            Some(&a1_unproven_r3),
            Some(&unproven_trust),
            None,
            TEST_NOW_MS,
            &revocations,
            &empty_floors,
        );
        assert_eq!(v.replacement, CardReplacement::Replace);
        assert_eq!(v.admitted_trust, Some(CachedCardTrust::OwnerSigned));

        // Row 16: different key with valid D => Replace (even at lower revision)
        let a2_del_r2 = card_for(&gid, &owner_hex, 2, TEST_NOW_MS, &admin2, Some(del2), None);
        let v = a2_del_r2.replacement_verdict_with_delegation(
            Some(&a1_unproven_r3),
            Some(&unproven_trust),
            None,
            TEST_NOW_MS,
            &revocations,
            &empty_floors,
        );
        assert_eq!(v.replacement, CardReplacement::Replace);
        assert!(matches!(
            v.admitted_trust,
            Some(CachedCardTrust::Delegated { .. })
        ));

        // Row 17: Unsigned cached => any signed Replaces
        let v = a1_del_r3.replacement_verdict_with_delegation(
            Some(&unsigned_r1),
            Some(&CachedCardTrust::Unsigned),
            None,
            TEST_NOW_MS,
            &revocations,
            &empty_floors,
        );
        assert_eq!(v.replacement, CardReplacement::Replace);
        assert!(matches!(
            v.admitted_trust,
            Some(CachedCardTrust::Delegated { .. })
        ));

        // Member path: authority comes from `roster_admins`, not delegation.
        let mut roster = BTreeSet::new();
        roster.insert(owner_hex.clone());
        let v = a1_del_r3.replacement_verdict_with_delegation(
            Some(&owner_r2),
            Some(&owner_trust),
            Some(&roster),
            TEST_NOW_MS,
            &revocations,
            &empty_floors,
        );
        assert_eq!(
            v.replacement,
            CardReplacement::Refused(CardRefusal::Authority)
        );
    }

    #[test]
    fn owner_offline_delegation_fabricated_owner_hijack_refused() {
        let real_owner = AgentKeypair::generate().unwrap();
        let real_admin = AgentKeypair::generate().unwrap();
        let fake_owner = AgentKeypair::generate().unwrap();
        let fake_admin = AgentKeypair::generate().unwrap();
        let gid = "cd".repeat(32);
        let real_owner_hex = agent_hex(&real_owner);
        let real_admin_hex = agent_hex(&real_admin);
        let fake_owner_hex = agent_hex(&fake_owner);
        let fake_admin_hex = agent_hex(&fake_admin);
        let revocations = RevocationSet::new();
        let floors = DelegationFloorRegister::default();

        let fake_del = CardDelegation::mint(
            &fake_owner,
            &gid,
            &fake_admin_hex,
            1,
            TEST_NOW_MS,
            DEFAULT_DELEGATION_VALIDITY_MS,
        )
        .unwrap();
        let fake_card = card_for(
            &gid,
            &fake_owner_hex,
            10,
            TEST_NOW_MS + 10,
            &fake_admin,
            Some(fake_del),
            None,
        );

        let cached_owner = card_for(
            &gid,
            &real_owner_hex,
            2,
            TEST_NOW_MS,
            &real_owner,
            None,
            None,
        );
        let v = fake_card.replacement_verdict_with_delegation(
            Some(&cached_owner),
            Some(&CachedCardTrust::OwnerSigned),
            None,
            TEST_NOW_MS,
            &revocations,
            &floors,
        );
        assert_eq!(
            v.replacement,
            CardReplacement::Refused(CardRefusal::Delegation)
        );

        let real_del = CardDelegation::mint(
            &real_owner,
            &gid,
            &real_admin_hex,
            2,
            TEST_NOW_MS,
            DEFAULT_DELEGATION_VALIDITY_MS,
        )
        .unwrap();
        let cached_del = card_for(
            &gid,
            &real_owner_hex,
            3,
            TEST_NOW_MS,
            &real_admin,
            Some(real_del.clone()),
            None,
        );
        let d_trust = CachedCardTrust::Delegated {
            delegate: real_admin_hex,
            granted_at_revision: real_del.granted_at_revision,
            expires_at: real_del.expires_at,
        };
        let v = fake_card.replacement_verdict_with_delegation(
            Some(&cached_del),
            Some(&d_trust),
            None,
            TEST_NOW_MS,
            &revocations,
            &floors,
        );
        assert_eq!(
            v.replacement,
            CardReplacement::Refused(CardRefusal::Delegation)
        );

        let cached_unproven = card_for(
            &gid,
            &real_owner_hex,
            3,
            TEST_NOW_MS,
            &real_admin,
            None,
            None,
        );
        let v = fake_card.replacement_verdict_with_delegation(
            Some(&cached_unproven),
            Some(&CachedCardTrust::Unproven),
            None,
            TEST_NOW_MS,
            &revocations,
            &floors,
        );
        assert_eq!(
            v.replacement,
            CardReplacement::Refused(CardRefusal::Delegation)
        );

        let mut cached_empty_owner = cached_unproven;
        cached_empty_owner.owner_agent_id.clear();
        let v = fake_card.replacement_verdict_with_delegation(
            Some(&cached_empty_owner),
            Some(&CachedCardTrust::Unproven),
            None,
            TEST_NOW_MS,
            &revocations,
            &floors,
        );
        assert_eq!(
            v.replacement,
            CardReplacement::Refused(CardRefusal::Delegation)
        );
    }

    #[test]
    fn owner_offline_delegation_same_key_refresh_without_valid_delegation_refused() {
        let owner = AgentKeypair::generate().unwrap();
        let admin = AgentKeypair::generate().unwrap();
        let gid = "ef".repeat(32);
        let owner_hex = agent_hex(&owner);
        let admin_hex = agent_hex(&admin);
        let revocations = RevocationSet::new();
        let floors = DelegationFloorRegister::default();

        let del = CardDelegation::mint(
            &owner,
            &gid,
            &admin_hex,
            2,
            TEST_NOW_MS,
            DEFAULT_DELEGATION_VALIDITY_MS,
        )
        .unwrap();
        let cached = card_for(
            &gid,
            &owner_hex,
            3,
            TEST_NOW_MS,
            &admin,
            Some(del.clone()),
            None,
        );
        let trust = CachedCardTrust::Delegated {
            delegate: admin_hex,
            granted_at_revision: del.granted_at_revision,
            expires_at: del.expires_at,
        };

        let no_del = card_for(&gid, &owner_hex, 4, TEST_NOW_MS + 1, &admin, None, None);
        let v = no_del.replacement_verdict_with_delegation(
            Some(&cached),
            Some(&trust),
            None,
            TEST_NOW_MS,
            &revocations,
            &floors,
        );
        assert_eq!(
            v.replacement,
            CardReplacement::Refused(CardRefusal::Delegation)
        );
        assert_eq!(v.conflict_detail(), "delegation_invalid");

        let expired_refresh = card_for(
            &gid,
            &owner_hex,
            4,
            del.expires_at,
            &admin,
            Some(del.clone()),
            None,
        );
        let v = expired_refresh.replacement_verdict_with_delegation(
            Some(&cached),
            Some(&trust),
            None,
            del.expires_at,
            &revocations,
            &floors,
        );
        assert_eq!(
            v.replacement,
            CardReplacement::Refused(CardRefusal::Delegation)
        );
        assert_eq!(v.conflict_detail(), "delegation_expired");

        let mut floored = DelegationFloorRegister::default();
        floored.record(&gid, &owner_hex, 4, TEST_NOW_MS, |_, _| true);
        let floored_refresh = card_for(
            &gid,
            &owner_hex,
            5,
            TEST_NOW_MS + 2,
            &admin,
            Some(del),
            None,
        );
        let v = floored_refresh.replacement_verdict_with_delegation(
            Some(&cached),
            Some(&trust),
            None,
            TEST_NOW_MS,
            &revocations,
            &floored,
        );
        assert_eq!(
            v.replacement,
            CardReplacement::Refused(CardRefusal::Delegation)
        );
        assert_eq!(v.conflict_detail(), "delegation_floored");
    }

    #[test]
    fn owner_offline_delegation_revoked_signer_and_revoked_owner_refused() {
        let owner = AgentKeypair::generate().unwrap();
        let admin = AgentKeypair::generate().unwrap();
        let gid = "33".repeat(32);
        let owner_hex = agent_hex(&owner);
        let admin_hex = agent_hex(&admin);
        let floors = DelegationFloorRegister::default();

        let del = CardDelegation::mint(
            &owner,
            &gid,
            &admin_hex,
            2,
            TEST_NOW_MS,
            DEFAULT_DELEGATION_VALIDITY_MS,
        )
        .unwrap();
        let cached_owner = card_for(&gid, &owner_hex, 2, TEST_NOW_MS, &owner, None, None);
        let admin_card = card_for(
            &gid,
            &owner_hex,
            3,
            TEST_NOW_MS + 1,
            &admin,
            Some(del.clone()),
            None,
        );

        let rev_admin = revoke_agent_set(&admin);
        let v = admin_card.replacement_verdict_with_delegation(
            Some(&cached_owner),
            Some(&CachedCardTrust::OwnerSigned),
            None,
            TEST_NOW_MS,
            &rev_admin,
            &floors,
        );
        assert_eq!(
            v.replacement,
            CardReplacement::Refused(CardRefusal::Delegation)
        );
        assert_eq!(v.conflict_detail(), "delegation_invalid");

        // Same-key Unproven refresh also blocked for revoked signer
        let cached_unproven = card_for(&gid, &owner_hex, 2, TEST_NOW_MS, &admin, None, None);
        let next_unproven = card_for(&gid, &owner_hex, 3, TEST_NOW_MS + 1, &admin, None, None);
        let v = next_unproven.replacement_verdict_with_delegation(
            Some(&cached_unproven),
            Some(&CachedCardTrust::Unproven),
            None,
            TEST_NOW_MS,
            &rev_admin,
            &floors,
        );
        assert_eq!(
            v.replacement,
            CardReplacement::Refused(CardRefusal::Authority)
        );

        // Revoked owner invalidates delegate's proof
        let rev_owner = revoke_agent_set(&owner);
        let v = admin_card.replacement_verdict_with_delegation(
            Some(&cached_owner),
            Some(&CachedCardTrust::OwnerSigned),
            None,
            TEST_NOW_MS,
            &rev_owner,
            &floors,
        );
        assert_eq!(
            v.replacement,
            CardReplacement::Refused(CardRefusal::Delegation)
        );
        assert_eq!(v.conflict_detail(), "delegation_invalid");
    }

    #[test]
    fn owner_offline_delegation_delegated_withdrawal_refused() {
        let owner = AgentKeypair::generate().unwrap();
        let admin = AgentKeypair::generate().unwrap();
        let gid = "44".repeat(32);
        let owner_hex = agent_hex(&owner);
        let admin_hex = agent_hex(&admin);
        let revocations = RevocationSet::new();
        let floors = DelegationFloorRegister::default();

        let del = CardDelegation::mint(
            &owner,
            &gid,
            &admin_hex,
            2,
            TEST_NOW_MS,
            DEFAULT_DELEGATION_VALIDITY_MS,
        )
        .unwrap();
        let cached_owner = card_for(&gid, &owner_hex, 2, TEST_NOW_MS, &owner, None, None);
        let cached_del = card_for(
            &gid,
            &owner_hex,
            3,
            TEST_NOW_MS + 1,
            &admin,
            Some(del.clone()),
            None,
        );
        let d_trust = CachedCardTrust::Delegated {
            delegate: admin_hex,
            granted_at_revision: del.granted_at_revision,
            expires_at: del.expires_at,
        };

        let mut admin_withdraw = sample_card();
        admin_withdraw.group_id = gid.clone();
        admin_withdraw.owner_agent_id = owner_hex.clone();
        admin_withdraw.revision = 10;
        admin_withdraw.issued_at = TEST_NOW_MS + 10;
        admin_withdraw.withdrawn = true;
        admin_withdraw.delegation = Some(del);
        admin_withdraw.sign(&admin).unwrap();

        assert_eq!(
            admin_withdraw
                .withdrawal_verdict_with_delegation(
                    Some(&cached_owner),
                    Some(&CachedCardTrust::OwnerSigned),
                    None,
                    TEST_NOW_MS,
                    &revocations,
                    &floors
                )
                .replacement,
            CardReplacement::Refused(CardRefusal::Authority)
        );
        assert_eq!(
            admin_withdraw
                .withdrawal_verdict_with_delegation(
                    Some(&cached_del),
                    Some(&d_trust),
                    None,
                    TEST_NOW_MS,
                    &revocations,
                    &floors
                )
                .replacement,
            CardReplacement::Refused(CardRefusal::Authority)
        );
        assert_eq!(
            admin_withdraw
                .withdrawal_verdict_with_delegation(
                    None,
                    None,
                    None,
                    TEST_NOW_MS,
                    &revocations,
                    &floors
                )
                .replacement,
            CardReplacement::Refused(CardRefusal::Authority)
        );

        let mut owner_withdraw = sample_card();
        owner_withdraw.group_id = gid;
        owner_withdraw.owner_agent_id = owner_hex;
        owner_withdraw.revision = 10;
        owner_withdraw.issued_at = TEST_NOW_MS + 10;
        owner_withdraw.withdrawn = true;
        owner_withdraw.sign(&owner).unwrap();
        assert_eq!(
            owner_withdraw
                .withdrawal_verdict_with_delegation(
                    Some(&cached_owner),
                    Some(&CachedCardTrust::OwnerSigned),
                    None,
                    TEST_NOW_MS,
                    &revocations,
                    &floors
                )
                .replacement,
            CardReplacement::Replace
        );
        assert_eq!(
            owner_withdraw
                .withdrawal_verdict_with_delegation(
                    Some(&cached_del),
                    Some(&d_trust),
                    None,
                    TEST_NOW_MS,
                    &revocations,
                    &floors
                )
                .replacement,
            CardReplacement::Replace
        );
    }

    #[test]
    fn owner_offline_delegation_floor_monotonic_and_kills_old_grant_plus_cached_owner_fallback() {
        let owner = AgentKeypair::generate().unwrap();
        let stranger = AgentKeypair::generate().unwrap();
        let admin = AgentKeypair::generate().unwrap();
        let gid = "55".repeat(32);
        let owner_hex = agent_hex(&owner);
        let stranger_hex = agent_hex(&stranger);
        let admin_hex = agent_hex(&admin);
        let revocations = RevocationSet::new();

        let mut floors = DelegationFloorRegister::default();
        assert!(floors.record(&gid, &owner_hex, 5, TEST_NOW_MS, |_, _| true));
        assert!(!floors.record(&gid, &owner_hex, 3, TEST_NOW_MS + 1, |_, _| true));
        assert_eq!(floors.get_at(&gid, &owner_hex, TEST_NOW_MS), Some(5));
        assert!(floors.record(&gid, &owner_hex, 7, TEST_NOW_MS + 2, |_, _| true));
        assert_eq!(floors.get_at(&gid, &owner_hex, TEST_NOW_MS + 2), Some(7));

        // Stranger's floored card only writes (G, stranger), never (G, owner)
        let stranger_card = card_for(
            &gid,
            &stranger_hex,
            99,
            TEST_NOW_MS,
            &stranger,
            None,
            Some(99),
        );
        assert!(floors.record_from_verified_card(
            &stranger_card,
            true,
            false,
            false,
            TEST_NOW_MS,
            |_, _| false
        ));
        assert_eq!(floors.get_at(&gid, &owner_hex, TEST_NOW_MS), Some(7));
        assert_eq!(floors.get_at(&gid, &stranger_hex, TEST_NOW_MS), Some(99));

        let old_del = CardDelegation::mint(
            &owner,
            &gid,
            &admin_hex,
            6,
            TEST_NOW_MS,
            DEFAULT_DELEGATION_VALIDITY_MS,
        )
        .unwrap();
        let new_del = CardDelegation::mint(
            &owner,
            &gid,
            &admin_hex,
            7,
            TEST_NOW_MS,
            DEFAULT_DELEGATION_VALIDITY_MS,
        )
        .unwrap();
        let old_card = card_for(
            &gid,
            &owner_hex,
            8,
            TEST_NOW_MS + 1,
            &admin,
            Some(old_del.clone()),
            None,
        );
        let new_card = card_for(
            &gid,
            &owner_hex,
            8,
            TEST_NOW_MS + 1,
            &admin,
            Some(new_del.clone()),
            None,
        );

        assert_eq!(
            old_del.verify(
                &old_card,
                &DelegationContext::default(),
                TEST_NOW_MS,
                &revocations,
                &floors
            ),
            Err(DelegationFailure::Floored)
        );
        assert_eq!(
            new_del.verify(
                &new_card,
                &DelegationContext::default(),
                TEST_NOW_MS,
                &revocations,
                &floors
            ),
            Ok(())
        );

        // Check 8 fallback: empty register, but cached OwnerSigned card carries delegation_floor = 7
        let empty_floors = DelegationFloorRegister::default();
        let cached_floored_owner =
            card_for(&gid, &owner_hex, 7, TEST_NOW_MS, &owner, None, Some(7));
        let v = old_card.replacement_verdict_with_delegation(
            Some(&cached_floored_owner),
            Some(&CachedCardTrust::OwnerSigned),
            None,
            TEST_NOW_MS,
            &revocations,
            &empty_floors,
        );
        assert_eq!(
            v.replacement,
            CardReplacement::Refused(CardRefusal::Delegation)
        );
        assert_eq!(v.conflict_detail(), "delegation_floored");
    }

    #[test]
    fn owner_offline_delegation_floor_signature_rules_and_v3_only() {
        let owner = AgentKeypair::generate().unwrap();
        let admin = AgentKeypair::generate().unwrap();
        let gid = "66".repeat(32);
        let owner_hex = agent_hex(&owner);

        // Floor Some(0) invalid on sign, verify, and register
        let mut c0 = sample_card();
        c0.group_id = gid.clone();
        c0.owner_agent_id = owner_hex.clone();
        c0.revision = 5;
        c0.delegation_floor = Some(0);
        assert!(c0.sign(&owner).is_err());
        let mut floors = DelegationFloorRegister::default();
        assert!(!floors.record(&gid, &owner_hex, 0, TEST_NOW_MS, |_, _| true));

        // Floor on non-owner card invalid on sign and verify
        let mut non_owner = sample_card();
        non_owner.group_id = gid.clone();
        non_owner.owner_agent_id = owner_hex.clone();
        non_owner.revision = 5;
        non_owner.delegation_floor = Some(3);
        assert!(non_owner.sign(&admin).is_err());

        // Floor > revision invalid on sign and verify
        let mut too_high = sample_card();
        too_high.group_id = gid.clone();
        too_high.owner_agent_id = owner_hex.clone();
        too_high.revision = 5;
        too_high.delegation_floor = Some(6);
        assert!(too_high.sign(&owner).is_err());

        // Valid v2 signature with floor attached afterwards MUST fail (v3-only)
        let mut v2 = card_for(&gid, &owner_hex, 5, TEST_NOW_MS, &owner, None, None);
        v2.verify_signature().unwrap();
        v2.delegation_floor = Some(5);
        assert!(v2.verify_signature().is_err());

        // Manually forge v3 signature with floor=0 or floor>rev or non-owner -> verify_signature rejects
        let mut bad0 = card_for(&gid, &owner_hex, 5, TEST_NOW_MS, &owner, None, Some(5));
        bad0.delegation_floor = Some(0);
        let sig0 = sign_with_ml_dsa(owner.secret_key(), &bad0.signable_bytes_v3(0)).unwrap();
        bad0.signature = hex::encode(sig0.as_bytes());
        assert!(bad0.verify_signature().is_err());

        let mut bad_hi = card_for(&gid, &owner_hex, 5, TEST_NOW_MS, &owner, None, Some(5));
        bad_hi.delegation_floor = Some(6);
        let sig_hi = sign_with_ml_dsa(owner.secret_key(), &bad_hi.signable_bytes_v3(6)).unwrap();
        bad_hi.signature = hex::encode(sig_hi.as_bytes());
        assert!(bad_hi.verify_signature().is_err());

        let mut bad_non_owner = card_for(&gid, &owner_hex, 5, TEST_NOW_MS, &admin, None, None);
        bad_non_owner.delegation_floor = Some(3);
        let sig_no =
            sign_with_ml_dsa(admin.secret_key(), &bad_non_owner.signable_bytes_v3(3)).unwrap();
        bad_non_owner.signature = hex::encode(sig_no.as_bytes());
        assert!(bad_non_owner.verify_signature().is_err());

        // Valid v3 card verifies; stripping or mutating floor fails
        let v3 = card_for(&gid, &owner_hex, 5, TEST_NOW_MS, &owner, None, Some(4));
        v3.verify_signature().unwrap();
        let mut stripped = v3.clone();
        stripped.delegation_floor = None;
        assert!(stripped.verify_signature().is_err());
        let mut mutated = v3;
        mutated.delegation_floor = Some(3);
        assert!(mutated.verify_signature().is_err());
    }

    #[test]
    fn owner_offline_delegation_floor_mixed_case_lookup_and_per_owner_cap() {
        let mut floors = DelegationFloorRegister::new(64, 4);
        let gid_lo = "a1b2c3d4".repeat(8);
        let gid_hi = gid_lo.to_ascii_uppercase();
        let owner_lo = "deadbeef".repeat(8);
        let owner_hi = owner_lo.to_ascii_uppercase();
        let owner_mix = "DeAdBeEf".repeat(8);

        assert!(floors.record(&gid_hi, &owner_mix, 12, TEST_NOW_MS, |_, _| false));
        assert_eq!(floors.get(&gid_lo, &owner_lo), Some(12));
        assert_eq!(floors.get_at(&gid_lo, &owner_hi, TEST_NOW_MS), Some(12));

        for i in 0..20u64 {
            let g = format!("{i:064x}");
            let owner_variant = match i % 3 {
                0 => owner_lo.as_str(),
                1 => owner_hi.as_str(),
                _ => owner_mix.as_str(),
            };
            floors.record(&g, owner_variant, 1 + i, TEST_NOW_MS + i, |_, _| false);
        }
        assert_eq!(floors.owner_entry_count(&owner_lo), 4);
        assert_eq!(floors.owner_entry_count(&owner_hi), 4);
    }

    #[test]
    fn owner_offline_delegation_floor_lru_flush_resistance_with_pinned_entries() {
        let mut floors = DelegationFloorRegister::new(32, 4);
        let real_group = "f0".repeat(32);
        let real_owner = "e0".repeat(32);
        let pinned_groups = BTreeSet::from([real_group.clone()]);

        assert!(
            floors.record(&real_group, &real_owner, 9, TEST_NOW_MS, |g, _| {
                pinned_groups.contains(g)
            })
        );

        for attacker_idx in 0..50u64 {
            let attacker_owner = format!("{:064x}", 0x1000 + attacker_idx);
            for j in 0..10u64 {
                let bogus_group = format!("{:064x}", 0x10_0000 + attacker_idx * 100 + j);
                floors.record(
                    &bogus_group,
                    &attacker_owner,
                    1 + j,
                    TEST_NOW_MS + attacker_idx * 10 + j,
                    |g, _| pinned_groups.contains(g),
                );
            }
            assert!(floors.owner_entry_count(&attacker_owner) <= 4);
        }

        assert_eq!(
            floors.get_at(&real_group, &real_owner, TEST_NOW_MS),
            Some(9)
        );
        // 1 pinned + at most 32 unpinned
        assert!(floors.len() <= 33);

        let bytes = floors.to_json_bytes().unwrap();
        let restored = DelegationFloorRegister::from_json_bytes(&bytes).unwrap();
        assert_eq!(
            restored.get_at(&real_group, &real_owner, TEST_NOW_MS),
            Some(9)
        );
    }

    #[test]
    fn owner_offline_delegation_stranger_owner_under_held_group_is_not_pinned() {
        let global_cap = 32;
        let mut floors = DelegationFloorRegister::new(global_cap, 4);
        let held_group = "f1".repeat(32);
        let real_owner = "e1".repeat(32);
        let pinned_keys = BTreeSet::from([(held_group.clone(), real_owner.clone())]);
        let is_pinned = |g: &str, o: &str| pinned_keys.contains(&(g.to_owned(), o.to_owned()));

        assert!(floors.record(&held_group, &real_owner, 9, TEST_NOW_MS, is_pinned));

        for i in 0..500u64 {
            let stranger_owner = format!("{:064x}", 0x2000 + i);
            let group_variant = if i % 2 == 0 {
                held_group.clone()
            } else {
                held_group.to_ascii_uppercase()
            };
            floors.record(
                &group_variant,
                &stranger_owner,
                1 + i,
                TEST_NOW_MS + 1 + i,
                is_pinned,
            );
        }

        assert!(floors.len() <= global_cap + 1, "len = {}", floors.len());
        assert_eq!(
            floors.get_at(&held_group, &real_owner, TEST_NOW_MS),
            Some(9)
        );
    }

    #[test]
    fn owner_offline_delegation_live_cache_pin_survives_multi_key_global_flood() {
        let global_cap = 32;
        let per_owner_cap = 4;
        let mut floors = DelegationFloorRegister::new(global_cap, per_owner_cap);
        let cached_group = "f2".repeat(32);
        let cached_owner = "e2".repeat(32);
        let mut cache_pinned = BTreeSet::from([(cached_group.clone(), cached_owner.clone())]);

        assert!(floors.record_with_global_pin(
            &cached_group,
            &cached_owner,
            11,
            TEST_NOW_MS,
            |_, _| false,
            |g, o| cache_pinned.contains(&(g.to_owned(), o.to_owned())),
        ));

        for owner_idx in 0..64u64 {
            let fresh_owner = format!("{:064x}", 0x3000 + owner_idx);
            for j in 0..2u64 {
                let bogus_group = format!("{:064x}", 0x30_0000 + owner_idx * 10 + j);
                floors.record_with_global_pin(
                    &bogus_group,
                    &fresh_owner,
                    1 + j,
                    TEST_NOW_MS + 1 + owner_idx * 10 + j,
                    |_, _| false,
                    |g, o| cache_pinned.contains(&(g.to_owned(), o.to_owned())),
                );
            }
        }

        assert_eq!(
            floors.get_at(&cached_group, &cached_owner, TEST_NOW_MS),
            Some(11)
        );
        assert!(floors.len() <= global_cap + 1, "len = {}", floors.len());

        let single_stranger = "d2".repeat(32);
        for j in 0..12u64 {
            let bogus_group = format!("{:064x}", 0x40_0000 + j);
            cache_pinned.insert((bogus_group.clone(), single_stranger.clone()));
            floors.record_with_global_pin(
                &bogus_group,
                &single_stranger,
                1 + j,
                TEST_NOW_MS + 10_000 + j,
                |_, _| false,
                |g, o| cache_pinned.contains(&(g.to_owned(), o.to_owned())),
            );
        }
        assert_eq!(floors.owner_entry_count(&single_stranger), per_owner_cap);
        assert_eq!(
            floors.get_at(&cached_group, &cached_owner, TEST_NOW_MS),
            Some(11)
        );
    }

    #[test]
    fn owner_offline_delegation_stripped_delegation_fail_closed() {
        let owner = AgentKeypair::generate().unwrap();
        let admin = AgentKeypair::generate().unwrap();
        let gid = "77".repeat(32);
        let owner_hex = agent_hex(&owner);
        let admin_hex = agent_hex(&admin);
        let revocations = RevocationSet::new();
        let floors = DelegationFloorRegister::default();

        let owner_card = card_for(&gid, &owner_hex, 2, TEST_NOW_MS, &owner, None, None);
        let del = CardDelegation::mint(
            &owner,
            &gid,
            &admin_hex,
            2,
            TEST_NOW_MS,
            DEFAULT_DELEGATION_VALIDITY_MS,
        )
        .unwrap();
        let delegated_card = card_for(
            &gid,
            &owner_hex,
            3,
            TEST_NOW_MS + 1,
            &admin,
            Some(del),
            None,
        );

        let v_ok = delegated_card.replacement_verdict_with_delegation(
            Some(&owner_card),
            Some(&CachedCardTrust::OwnerSigned),
            None,
            TEST_NOW_MS,
            &revocations,
            &floors,
        );
        assert_eq!(v_ok.replacement, CardReplacement::Replace);

        let mut stripped = delegated_card;
        stripped.delegation = None;
        stripped.verify_signature().unwrap();
        let v_stripped = stripped.replacement_verdict_with_delegation(
            Some(&owner_card),
            Some(&CachedCardTrust::OwnerSigned),
            None,
            TEST_NOW_MS,
            &revocations,
            &floors,
        );
        assert_eq!(
            v_stripped.replacement,
            CardReplacement::Refused(CardRefusal::Authority)
        );
        assert_eq!(v_stripped.conflict_detail(), "authority_unknown");
    }

    #[test]
    fn owner_offline_delegation_json_roundtrip_old_node_sim_and_wire_v4_unchanged() {
        use crate::groups::wire_v4::{GroupWireV4Error, GROUP_CARD_V4_PREFIX};

        #[derive(Deserialize)]
        struct OldNodeGroupCard {
            group_id: String,
            name: String,
            description: String,
            #[serde(default)]
            avatar_url: Option<String>,
            #[serde(default)]
            banner_url: Option<String>,
            #[serde(default)]
            tags: Vec<String>,
            policy_summary: GroupPolicySummary,
            owner_agent_id: String,
            admin_count: u32,
            member_count: u32,
            created_at: u64,
            updated_at: u64,
            request_access_enabled: bool,
            #[serde(default)]
            metadata_topic: Option<String>,
            #[serde(default)]
            revision: u64,
            #[serde(default)]
            state_hash: String,
            #[serde(default)]
            prev_state_hash: Option<String>,
            #[serde(default)]
            issued_at: u64,
            #[serde(default)]
            expires_at: u64,
            #[serde(default)]
            authority_agent_id: String,
            #[serde(default)]
            authority_public_key: String,
            #[serde(default)]
            withdrawn: bool,
            #[serde(default)]
            signature: String,
        }

        impl OldNodeGroupCard {
            fn into_old_card(self) -> GroupCard {
                GroupCard {
                    group_id: self.group_id,
                    name: self.name,
                    description: self.description,
                    avatar_url: self.avatar_url,
                    banner_url: self.banner_url,
                    tags: self.tags,
                    policy_summary: self.policy_summary,
                    owner_agent_id: self.owner_agent_id,
                    admin_count: self.admin_count,
                    member_count: self.member_count,
                    created_at: self.created_at,
                    updated_at: self.updated_at,
                    request_access_enabled: self.request_access_enabled,
                    metadata_topic: self.metadata_topic,
                    revision: self.revision,
                    state_hash: self.state_hash,
                    prev_state_hash: self.prev_state_hash,
                    issued_at: self.issued_at,
                    expires_at: self.expires_at,
                    authority_agent_id: self.authority_agent_id,
                    authority_public_key: self.authority_public_key,
                    withdrawn: self.withdrawn,
                    signature: self.signature,
                    delegation: None,
                    delegation_floor: None,
                    creation_nonce: None,
                }
            }
        }

        let owner = AgentKeypair::generate().unwrap();
        let admin = AgentKeypair::generate().unwrap();
        let gid = "88".repeat(32);
        let owner_hex = agent_hex(&owner);
        let admin_hex = agent_hex(&admin);

        // Non-delegated, non-floored card: X0XGC4 unchanged and JSON omits new keys
        let plain = card_for(&gid, &owner_hex, 2, TEST_NOW_MS, &owner, None, None);
        let wire_plain = plain.encode_wire().unwrap();
        let v4_plain = plain.encode_v4().unwrap();
        assert_eq!(wire_plain, v4_plain);
        assert!(wire_plain.starts_with(GROUP_CARD_V4_PREFIX));
        assert_eq!(GroupCard::decode_wire(&wire_plain).unwrap(), plain);
        let plain_json = serde_json::to_string(&plain).unwrap();
        assert!(!plain_json.contains("delegation"));

        // Delegated card: JSON chosen, round-trips, X0XGC4 refuses
        let del = CardDelegation::mint(
            &owner,
            &gid,
            &admin_hex,
            2,
            TEST_NOW_MS,
            DEFAULT_DELEGATION_VALIDITY_MS,
        )
        .unwrap();
        let delegated = card_for(
            &gid,
            &owner_hex,
            3,
            TEST_NOW_MS + 1,
            &admin,
            Some(del),
            None,
        );
        assert_eq!(
            delegated.encode_v4(),
            Err(GroupWireV4Error::RequiresJsonEncoding)
        );
        let wire_del = delegated.encode_wire().unwrap();
        assert_eq!(wire_del.first(), Some(&b'{'));
        assert_eq!(GroupCard::decode_wire(&wire_del).unwrap(), delegated);

        // Old-node simulation on delegated card: unknown keys ignored, v2 sig passes,
        // non-member refuses, member accepts via roster
        let old_del = serde_json::from_slice::<OldNodeGroupCard>(&wire_del)
            .unwrap()
            .into_old_card();
        old_del.verify_signature().unwrap();
        assert_eq!(
            old_del.replacement_verdict(Some(&plain), &BTreeSet::new()),
            CardReplacement::Refused(CardRefusal::Authority)
        );
        let roster = BTreeSet::from([owner_hex.clone(), admin_hex]);
        assert_eq!(
            old_del.replacement_verdict(Some(&plain), &roster),
            CardReplacement::Replace
        );

        // Floored owner card: JSON chosen, round-trips, X0XGC4 refuses, old-node v2 verify fails
        let floored = card_for(&gid, &owner_hex, 4, TEST_NOW_MS + 2, &owner, None, Some(4));
        assert_eq!(
            floored.encode_v4(),
            Err(GroupWireV4Error::RequiresJsonEncoding)
        );
        let wire_floored = floored.encode_wire().unwrap();
        assert_eq!(wire_floored.first(), Some(&b'{'));
        assert_eq!(GroupCard::decode_wire(&wire_floored).unwrap(), floored);

        let old_floored = serde_json::from_slice::<OldNodeGroupCard>(&wire_floored)
            .unwrap()
            .into_old_card();
        assert!(old_floored.verify_signature().is_err());
    }

    #[test]
    fn owner_offline_delegation_exact_case_verify_trust_inference_stub_owner_and_conflict_details()
    {
        let owner = AgentKeypair::generate().unwrap();
        let other = AgentKeypair::generate().unwrap();
        let admin = AgentKeypair::generate().unwrap();
        let gid = "ab".repeat(32);
        let owner_hex = agent_hex(&owner);
        let other_hex = agent_hex(&other);
        let admin_hex = agent_hex(&admin);
        let revocations = RevocationSet::new();
        let floors = DelegationFloorRegister::default();

        // NIT 8: verify_signature requires exact-case authority_agent_id.
        let mut upper_auth = card_for(&gid, &owner_hex, 2, TEST_NOW_MS, &owner, None, None);
        upper_auth.authority_agent_id = upper_auth.authority_agent_id.to_ascii_uppercase();
        assert!(upper_auth.verify_signature().is_err());

        // NIT 9: incoming card signed by cached.owner_agent_id whose own
        // owner_agent_id differs must not be recorded as OwnerSigned.
        let cached_unproven = card_for(&gid, &owner_hex, 2, TEST_NOW_MS, &admin, None, None);
        let incoming_mismatched_owner =
            card_for(&gid, &other_hex, 3, TEST_NOW_MS + 1, &owner, None, None);
        let v_unproven = incoming_mismatched_owner.replacement_verdict_with_delegation(
            Some(&cached_unproven),
            Some(&CachedCardTrust::Unproven),
            None,
            TEST_NOW_MS + 1,
            &revocations,
            &floors,
        );
        assert_eq!(v_unproven.replacement, CardReplacement::Replace);
        assert_eq!(v_unproven.admitted_trust, Some(CachedCardTrust::Unproven));

        // NIT 10: stub_genesis_owner rejects a delegated card claiming a different owner.
        let fake_del = CardDelegation::mint(
            &other,
            &gid,
            &admin_hex,
            2,
            TEST_NOW_MS,
            DEFAULT_DELEGATION_VALIDITY_MS,
        )
        .unwrap();
        let fake_del_card = card_for(
            &gid,
            &other_hex,
            3,
            TEST_NOW_MS + 1,
            &admin,
            Some(fake_del),
            None,
        );
        let mut floors_with_entry = DelegationFloorRegister::default();
        floors_with_entry.record(&gid, &other_hex, 1, TEST_NOW_MS, |_, _| true);
        let ctx_with_stub = DelegationContext {
            cached_card: None,
            cached_trust: None,
            stub_genesis_owner: Some(&owner_hex),
        };
        let v_stub = fake_del_card.replacement_verdict_with_context(
            &ctx_with_stub,
            None,
            TEST_NOW_MS + 1,
            &revocations,
            &floors_with_entry,
        );
        assert_eq!(
            v_stub.replacement,
            CardReplacement::Refused(CardRefusal::Delegation)
        );
        assert_eq!(v_stub.conflict_detail(), "delegation_invalid");

        // NIT 11: RevisionStep and RevisionCeiling map to accurate conflict_detail values.
        let owner_r2 = card_for(&gid, &owner_hex, 2, TEST_NOW_MS, &owner, None, None);
        let owner_big_step = card_for(
            &gid,
            &owner_hex,
            2 + MAX_CARD_REVISION_STEP + 1,
            TEST_NOW_MS + 1,
            &owner,
            None,
            None,
        );
        let v_step = owner_big_step.replacement_verdict_with_delegation(
            Some(&owner_r2),
            Some(&CachedCardTrust::OwnerSigned),
            None,
            TEST_NOW_MS + 1,
            &revocations,
            &floors,
        );
        assert_eq!(
            v_step.replacement,
            CardReplacement::Refused(CardRefusal::RevisionStep)
        );
        assert_eq!(v_step.conflict_detail(), "revision_step");

        let owner_max = card_for(
            &gid,
            &owner_hex,
            u64::MAX,
            TEST_NOW_MS + 1,
            &owner,
            None,
            None,
        );
        let v_ceil = owner_max.replacement_verdict_with_delegation(
            Some(&owner_r2),
            Some(&CachedCardTrust::OwnerSigned),
            None,
            TEST_NOW_MS + 1,
            &revocations,
            &floors,
        );
        assert_eq!(
            v_ceil.replacement,
            CardReplacement::Refused(CardRefusal::RevisionCeiling)
        );
        assert_eq!(v_ceil.conflict_detail(), "revision_ceiling");
    }

    #[test]
    fn owner_offline_delegation_unsigned_laundering_blocked_when_floored() {
        let owner = AgentKeypair::generate().unwrap();
        let admin = AgentKeypair::generate().unwrap();
        let attacker = AgentKeypair::generate().unwrap();
        let gid = "c1".repeat(32);
        let owner_hex = agent_hex(&owner);
        let admin_hex = agent_hex(&admin);
        let attacker_hex = agent_hex(&attacker);
        let revocations = RevocationSet::new();

        let mut unsigned_card = sample_card();
        unsigned_card.group_id = gid.clone();
        unsigned_card.owner_agent_id = owner_hex.clone();
        unsigned_card.revision = 1;
        unsigned_card.issued_at = TEST_NOW_MS;
        unsigned_card.expires_at = TEST_NOW_MS + 86_400_000;
        assert!(!unsigned_card.is_signed());

        let empty_floors = DelegationFloorRegister::default();
        let v_unfloored_unsigned = unsigned_card.replacement_verdict_with_delegation(
            None,
            None,
            None,
            TEST_NOW_MS,
            &revocations,
            &empty_floors,
        );
        assert_eq!(v_unfloored_unsigned.replacement, CardReplacement::Replace);
        assert_eq!(
            v_unfloored_unsigned.admitted_trust,
            Some(CachedCardTrust::Unsigned)
        );

        let mut floors = DelegationFloorRegister::default();
        assert!(floors.record(&gid, &owner_hex, 5, TEST_NOW_MS, |_, _| true));

        let v_floored_unsigned = unsigned_card.replacement_verdict_with_delegation(
            None,
            None,
            None,
            TEST_NOW_MS,
            &revocations,
            &floors,
        );
        assert_eq!(
            v_floored_unsigned.replacement,
            CardReplacement::Refused(CardRefusal::Authority)
        );
        assert_eq!(v_floored_unsigned.conflict_detail(), "authority_unknown");

        let mut unsigned_higher = unsigned_card.clone();
        unsigned_higher.revision = 2;
        unsigned_higher.issued_at = TEST_NOW_MS + 1;
        let v_unsigned_over_unsigned = unsigned_higher.replacement_verdict_with_delegation(
            Some(&unsigned_card),
            Some(&CachedCardTrust::Unsigned),
            None,
            TEST_NOW_MS + 1,
            &revocations,
            &floors,
        );
        assert_eq!(
            v_unsigned_over_unsigned.replacement,
            CardReplacement::Refused(CardRefusal::Authority)
        );

        let admin_no_del = card_for(&gid, &owner_hex, 6, TEST_NOW_MS + 2, &admin, None, None);
        let v_signed_over_unsigned_no_del = admin_no_del.replacement_verdict_with_delegation(
            Some(&unsigned_card),
            Some(&CachedCardTrust::Unsigned),
            None,
            TEST_NOW_MS + 2,
            &revocations,
            &floors,
        );
        assert_eq!(
            v_signed_over_unsigned_no_del.replacement,
            CardReplacement::Refused(CardRefusal::Authority)
        );
        assert_eq!(
            v_signed_over_unsigned_no_del.conflict_detail(),
            "authority_unknown"
        );

        let v_unfloored_signed_over_unsigned = admin_no_del.replacement_verdict_with_delegation(
            Some(&unsigned_card),
            Some(&CachedCardTrust::Unsigned),
            None,
            TEST_NOW_MS + 2,
            &revocations,
            &empty_floors,
        );
        assert_eq!(
            v_unfloored_signed_over_unsigned.replacement,
            CardReplacement::Replace
        );
        assert_eq!(
            v_unfloored_signed_over_unsigned.admitted_trust,
            Some(CachedCardTrust::Unproven)
        );

        let stale_del = CardDelegation::mint(
            &owner,
            &gid,
            &admin_hex,
            4,
            TEST_NOW_MS,
            DEFAULT_DELEGATION_VALIDITY_MS,
        )
        .unwrap();
        let admin_stale_del = card_for(
            &gid,
            &owner_hex,
            6,
            TEST_NOW_MS + 2,
            &admin,
            Some(stale_del),
            None,
        );
        let v_stale_del = admin_stale_del.replacement_verdict_with_delegation(
            Some(&unsigned_card),
            Some(&CachedCardTrust::Unsigned),
            None,
            TEST_NOW_MS + 2,
            &revocations,
            &floors,
        );
        assert_eq!(
            v_stale_del.replacement,
            CardReplacement::Refused(CardRefusal::Delegation)
        );
        assert_eq!(v_stale_del.conflict_detail(), "delegation_floored");

        let live_del = CardDelegation::mint(
            &owner,
            &gid,
            &admin_hex,
            5,
            TEST_NOW_MS,
            DEFAULT_DELEGATION_VALIDITY_MS,
        )
        .unwrap();
        let admin_live_del = card_for(
            &gid,
            &owner_hex,
            6,
            TEST_NOW_MS + 2,
            &admin,
            Some(live_del.clone()),
            None,
        );
        let v_live_del = admin_live_del.replacement_verdict_with_delegation(
            Some(&unsigned_card),
            Some(&CachedCardTrust::Unsigned),
            None,
            TEST_NOW_MS + 2,
            &revocations,
            &floors,
        );
        assert_eq!(v_live_del.replacement, CardReplacement::Replace);
        assert_eq!(v_live_del.admitted_trust, Some(delegated_trust(&live_del)));

        let revoked_admin_set = revoke_agent_set(&admin);
        let v_revoked_del = admin_live_del.replacement_verdict_with_delegation(
            Some(&unsigned_card),
            Some(&CachedCardTrust::Unsigned),
            None,
            TEST_NOW_MS + 2,
            &revoked_admin_set,
            &floors,
        );
        assert_eq!(
            v_revoked_del.replacement,
            CardReplacement::Refused(CardRefusal::Delegation)
        );
        assert_eq!(v_revoked_del.conflict_detail(), "delegation_invalid");

        let owner_signed = card_for(&gid, &owner_hex, 6, TEST_NOW_MS + 2, &owner, None, None);
        let v_owner = owner_signed.replacement_verdict_with_delegation(
            Some(&unsigned_card),
            Some(&CachedCardTrust::Unsigned),
            None,
            TEST_NOW_MS + 2,
            &revocations,
            &floors,
        );
        assert_eq!(v_owner.replacement, CardReplacement::Replace);
        assert_eq!(v_owner.admitted_trust, Some(CachedCardTrust::OwnerSigned));

        let attacker_self_owner = card_for(
            &gid,
            &attacker_hex,
            6,
            TEST_NOW_MS + 2,
            &attacker,
            None,
            None,
        );
        let v_hijack = attacker_self_owner.replacement_verdict_with_delegation(
            Some(&unsigned_card),
            Some(&CachedCardTrust::Unsigned),
            None,
            TEST_NOW_MS + 2,
            &revocations,
            &floors,
        );
        assert_eq!(
            v_hijack.replacement,
            CardReplacement::Refused(CardRefusal::Authority)
        );

        let mut unsigned_other_owner = unsigned_card.clone();
        unsigned_other_owner.owner_agent_id = attacker_hex.clone();
        let v_cross_owner = admin_no_del.replacement_verdict_with_delegation(
            Some(&unsigned_other_owner),
            Some(&CachedCardTrust::Unsigned),
            None,
            TEST_NOW_MS + 2,
            &revocations,
            &floors,
        );
        assert_eq!(
            v_cross_owner.replacement,
            CardReplacement::Refused(CardRefusal::Authority)
        );
    }

    #[test]
    fn owner_offline_delegation_legacy_verdict_wrappers_strip_delegation_and_ignore_issued_at() {
        let owner = AgentKeypair::generate().unwrap();
        let admin = AgentKeypair::generate().unwrap();
        let admin2 = AgentKeypair::generate().unwrap();
        let gid = "c2".repeat(32);
        let owner_hex = agent_hex(&owner);
        let admin_hex = agent_hex(&admin);
        let admin2_hex = agent_hex(&admin2);
        let empty_roster = BTreeSet::new();

        let owner_card = card_for(&gid, &owner_hex, 2, TEST_NOW_MS, &owner, None, None);

        let live_del = CardDelegation::mint(
            &owner,
            &gid,
            &admin_hex,
            2,
            TEST_NOW_MS,
            DEFAULT_DELEGATION_VALIDITY_MS,
        )
        .unwrap();
        let delegated_live = card_for(
            &gid,
            &owner_hex,
            3,
            TEST_NOW_MS + 1_000,
            &admin,
            Some(live_del),
            None,
        );
        assert_eq!(
            delegated_live.replacement_verdict(Some(&owner_card), &empty_roster),
            CardReplacement::Refused(CardRefusal::Authority)
        );

        let expired_del = CardDelegation::mint(&owner, &gid, &admin_hex, 2, 1_000, 60_000).unwrap();
        let backdated_expired = card_for(
            &gid,
            &owner_hex,
            3,
            2_000,
            &admin,
            Some(expired_del.clone()),
            None,
        );
        assert_eq!(
            backdated_expired.replacement_verdict(Some(&owner_card), &empty_roster),
            CardReplacement::Refused(CardRefusal::Authority)
        );

        let cached_admin = card_for(&gid, &owner_hex, 2, TEST_NOW_MS, &admin, None, None);
        let del_admin2 = CardDelegation::mint(&owner, &gid, &admin2_hex, 2, 1_000, 60_000).unwrap();
        let admin2_card = card_for(&gid, &owner_hex, 3, 2_000, &admin2, Some(del_admin2), None);
        assert_eq!(
            admin2_card.replacement_verdict(Some(&cached_admin), &empty_roster),
            CardReplacement::Refused(CardRefusal::Authority)
        );

        let mut delegated_withdrawal = backdated_expired.clone();
        delegated_withdrawal.withdrawn = true;
        delegated_withdrawal.sign(&admin).unwrap();
        assert_eq!(
            delegated_withdrawal.withdrawal_verdict(Some(&owner_card), &empty_roster),
            CardReplacement::Refused(CardRefusal::Authority)
        );

        let mut plain_withdrawal = delegated_withdrawal.clone();
        plain_withdrawal.delegation = None;
        assert_eq!(
            delegated_withdrawal.withdrawal_verdict(None, &empty_roster),
            plain_withdrawal.withdrawal_verdict(None, &empty_roster)
        );

        let member_roster = BTreeSet::from([owner_hex, admin_hex]);
        assert_eq!(
            delegated_live.replacement_verdict(Some(&owner_card), &member_roster),
            CardReplacement::Replace
        );
        assert_eq!(
            delegated_withdrawal.withdrawal_verdict(Some(&owner_card), &member_roster),
            CardReplacement::Replace
        );
    }

    #[test]
    fn owner_offline_delegation_floor_register_ttl_expiry_and_prune() {
        const { assert!(FLOOR_REGISTER_TTL_MS >= MAX_DELEGATION_VALIDITY_MS) };

        let mut floors = DelegationFloorRegister::default();
        let gid1 = "d1".repeat(32);
        let gid2 = "d2".repeat(32);
        let owner_hex = "e1".repeat(32);
        let t0 = TEST_NOW_MS;
        let t1 = t0 + 10_000;

        assert!(floors.record(&gid1, &owner_hex, 5, t0, |_, _| false));
        assert!(floors.record(&gid2, &owner_hex, 8, t1, |_, _| false));

        assert_eq!(floors.get_at(&gid1, &owner_hex, t0), Some(5));
        assert_eq!(
            floors.get_at(&gid1, &owner_hex, t0 + FLOOR_REGISTER_TTL_MS - 1),
            Some(5)
        );
        assert_eq!(floors.prune_expired(t0 + FLOOR_REGISTER_TTL_MS - 1), 0);
        assert_eq!(floors.len(), 2);

        let expiry_1 = t0 + FLOOR_REGISTER_TTL_MS;
        assert_eq!(floors.get_at(&gid1, &owner_hex, expiry_1), None);
        assert_eq!(floors.get_at(&gid1, &owner_hex, expiry_1 + 1), None);
        assert_eq!(floors.get_at(&gid2, &owner_hex, expiry_1), Some(8));

        assert_eq!(floors.prune_expired(expiry_1), 1);
        assert_eq!(floors.len(), 1);
        assert_eq!(floors.get(&gid1, &owner_hex), None);
        assert_eq!(floors.get(&gid2, &owner_hex), Some(8));

        assert_eq!(floors.prune_expired(t1 + FLOOR_REGISTER_TTL_MS), 1);
        assert!(floors.is_empty());
        assert_eq!(
            floors.get_at(&gid2, &owner_hex, t1 + FLOOR_REGISTER_TTL_MS),
            None
        );
    }

    #[test]
    fn owner_offline_delegation_verify_for_admin_delivery_paths() {
        let owner = AgentKeypair::generate().unwrap();
        let admin = AgentKeypair::generate().unwrap();
        let other = AgentKeypair::generate().unwrap();
        let gid = "d3".repeat(32);
        let other_gid = "d4".repeat(32);
        let owner_hex = agent_hex(&owner);
        let admin_hex = agent_hex(&admin);
        let other_hex = agent_hex(&other);
        let revocations = RevocationSet::new();
        let mut floors = DelegationFloorRegister::default();

        let del = CardDelegation::mint(
            &owner,
            &gid,
            &admin_hex,
            5,
            TEST_NOW_MS,
            DEFAULT_DELEGATION_VALIDITY_MS,
        )
        .unwrap();

        assert_eq!(
            del.verify_for_admin_delivery(
                &gid,
                &owner_hex,
                &admin_hex,
                5,
                GroupAdmission::RequestAccess,
                TEST_NOW_MS,
                &revocations,
                &floors,
            ),
            Ok(())
        );
        assert_eq!(
            del.verify_for_admin_delivery(
                &gid,
                &owner_hex,
                &admin_hex,
                7,
                GroupAdmission::InviteOnly,
                TEST_NOW_MS + 1_000,
                &revocations,
                &floors,
            ),
            Ok(())
        );

        assert_eq!(
            del.verify_for_admin_delivery(
                &gid,
                &owner_hex,
                &admin_hex,
                5,
                GroupAdmission::OwnerCertified(crate::identity::UserId([0x42; 32])),
                TEST_NOW_MS,
                &revocations,
                &floors,
            ),
            Err(DelegationFailure::Invalid)
        );
        assert_eq!(
            del.verify_for_admin_delivery(
                &gid,
                &owner_hex,
                &admin_hex,
                5,
                GroupAdmission::Unknown,
                TEST_NOW_MS,
                &revocations,
                &floors,
            ),
            Err(DelegationFailure::Invalid)
        );

        floors.record(&gid, &owner_hex, 5, TEST_NOW_MS, |_, _| true);
        assert_eq!(
            del.verify_for_admin_delivery(
                &gid,
                &owner_hex,
                &admin_hex,
                5,
                GroupAdmission::RequestAccess,
                TEST_NOW_MS,
                &revocations,
                &floors,
            ),
            Ok(())
        );

        floors.record(&gid, &owner_hex, 6, TEST_NOW_MS, |_, _| true);
        assert_eq!(
            del.verify_for_admin_delivery(
                &gid,
                &owner_hex,
                &admin_hex,
                6,
                GroupAdmission::RequestAccess,
                TEST_NOW_MS,
                &revocations,
                &floors,
            ),
            Err(DelegationFailure::Floored)
        );

        let empty_floors = DelegationFloorRegister::default();
        assert_eq!(
            del.verify_for_admin_delivery(
                &gid,
                &owner_hex,
                &admin_hex,
                5,
                GroupAdmission::RequestAccess,
                del.expires_at,
                &revocations,
                &empty_floors,
            ),
            Err(DelegationFailure::Expired)
        );

        let revoked_admin = revoke_agent_set(&admin);
        assert_eq!(
            del.verify_for_admin_delivery(
                &gid,
                &owner_hex,
                &admin_hex,
                5,
                GroupAdmission::RequestAccess,
                TEST_NOW_MS,
                &revoked_admin,
                &empty_floors,
            ),
            Err(DelegationFailure::Invalid)
        );
        let revoked_owner = revoke_agent_set(&owner);
        assert_eq!(
            del.verify_for_admin_delivery(
                &gid,
                &owner_hex,
                &admin_hex,
                5,
                GroupAdmission::RequestAccess,
                TEST_NOW_MS,
                &revoked_owner,
                &empty_floors,
            ),
            Err(DelegationFailure::Invalid)
        );

        assert_eq!(
            del.verify_for_admin_delivery(
                &other_gid,
                &owner_hex,
                &admin_hex,
                5,
                GroupAdmission::RequestAccess,
                TEST_NOW_MS,
                &revocations,
                &empty_floors,
            ),
            Err(DelegationFailure::Invalid)
        );
        assert_eq!(
            del.verify_for_admin_delivery(
                &gid,
                &other_hex,
                &admin_hex,
                5,
                GroupAdmission::RequestAccess,
                TEST_NOW_MS,
                &revocations,
                &empty_floors,
            ),
            Err(DelegationFailure::Invalid)
        );
        assert_eq!(
            del.verify_for_admin_delivery(
                &gid,
                &owner_hex,
                &other_hex,
                5,
                GroupAdmission::RequestAccess,
                TEST_NOW_MS,
                &revocations,
                &empty_floors,
            ),
            Err(DelegationFailure::Invalid)
        );
        assert_eq!(
            del.verify_for_admin_delivery(
                &gid,
                &owner_hex,
                &admin_hex,
                4,
                GroupAdmission::RequestAccess,
                TEST_NOW_MS,
                &revocations,
                &empty_floors,
            ),
            Err(DelegationFailure::Invalid)
        );
    }

    #[tokio::test]
    async fn owner_offline_delegation_floor_register_save_to_and_load_from_real_paths() {
        let dir = tempfile::tempdir().unwrap();
        let nested_path = dir.path().join("nested/state/delegation-floors.json");

        let absent = DelegationFloorRegister::load_from(&nested_path).await;
        assert!(absent.is_empty());
        assert!(!absent.is_fail_closed());

        let owner = AgentKeypair::generate().unwrap();
        let owner_hex = agent_hex(&owner);
        let gid1 = "e2".repeat(32);
        let gid2 = "e3".repeat(32);

        let mut reg = DelegationFloorRegister::default();
        assert!(reg.record(&gid1, &owner_hex, 7, TEST_NOW_MS, |_, _| true));
        assert!(reg.record(&gid2, &owner_hex, 11, TEST_NOW_MS + 50, |_, _| false));
        reg.save_to(&nested_path).await.unwrap();

        let mut entries = tokio::fs::read_dir(nested_path.parent().unwrap())
            .await
            .unwrap();
        let mut names = Vec::new();
        while let Some(ent) = entries.next_entry().await.unwrap() {
            names.push(ent.file_name().to_string_lossy().into_owned());
        }
        assert_eq!(names, vec!["delegation-floors.json".to_string()]);

        let loaded = DelegationFloorRegister::load_from(&nested_path).await;
        assert!(!loaded.is_fail_closed());
        assert_eq!(loaded.get_at(&gid1, &owner_hex, TEST_NOW_MS), Some(7));
        assert_eq!(loaded.get_at(&gid2, &owner_hex, TEST_NOW_MS + 50), Some(11));
        assert_eq!(
            loaded.get_at(&gid1, &owner_hex, TEST_NOW_MS + FLOOR_REGISTER_TTL_MS),
            None
        );

        let corrupt_dir = tempfile::tempdir().unwrap();
        let corrupt_path = corrupt_dir.path().join("delegation-floors.json");
        tokio::fs::write(&corrupt_path, b"{truncated-json")
            .await
            .unwrap();

        let mut failed_closed = DelegationFloorRegister::load_from(&corrupt_path).await;
        assert!(failed_closed.is_fail_closed());
        assert_eq!(
            failed_closed.get_at(&gid1, &owner_hex, TEST_NOW_MS),
            Some(u64::MAX)
        );

        let mut has_corrupt_backup = false;
        let mut rd = tokio::fs::read_dir(corrupt_dir.path()).await.unwrap();
        while let Some(ent) = rd.next_entry().await.unwrap() {
            if ent
                .file_name()
                .to_string_lossy()
                .starts_with("delegation-floors.json.corrupt.")
            {
                has_corrupt_backup = true;
                break;
            }
        }
        assert!(has_corrupt_backup);

        let reloaded_fail_closed = DelegationFloorRegister::load_from(&corrupt_path).await;
        assert!(reloaded_fail_closed.is_fail_closed());
        assert_eq!(
            reloaded_fail_closed.get_at(&gid1, &owner_hex, TEST_NOW_MS),
            Some(u64::MAX)
        );

        let owner_reseed_card = card_for(&gid1, &owner_hex, 9, TEST_NOW_MS, &owner, None, Some(9));
        assert!(failed_closed.record_from_verified_card(
            &owner_reseed_card,
            true,
            false,
            false,
            TEST_NOW_MS,
            |_, _| true,
        ));
        failed_closed.save_to(&corrupt_path).await.unwrap();

        let after_reseed = DelegationFloorRegister::load_from(&corrupt_path).await;
        assert!(after_reseed.is_fail_closed());
        assert_eq!(after_reseed.get_at(&gid1, &owner_hex, TEST_NOW_MS), Some(9));
        assert_eq!(
            after_reseed.get_at(&gid2, &owner_hex, TEST_NOW_MS),
            Some(u64::MAX)
        );

        let unreadable_as_dir = dir.path().join("is-a-directory");
        tokio::fs::create_dir_all(&unreadable_as_dir).await.unwrap();
        let blocked = DelegationFloorRegister::load_from(&unreadable_as_dir).await;
        assert!(blocked.is_fail_closed());
        assert!(blocked.save_to(&unreadable_as_dir).await.is_err());
    }

    #[tokio::test]
    async fn owner_offline_delegation_fail_closed_expires_and_gates_unfloored_reseeds() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("delegation-floors.json");
        tokio::fs::write(&path, b"{corrupt").await.unwrap();

        let owner = AgentKeypair::generate().unwrap();
        let stranger = AgentKeypair::generate().unwrap();
        let owner_hex = agent_hex(&owner);
        let stranger_hex = agent_hex(&stranger);
        let gid1 = "f1".repeat(32);
        let gid2 = "f2".repeat(32);
        let gid3 = "f3".repeat(32);
        let corrupt_at = TEST_NOW_MS;

        let mut reg = DelegationFloorRegister::load_from_at(&path, corrupt_at).await;
        assert!(reg.is_fail_closed());
        assert!(reg.is_fail_closed_at(corrupt_at));
        assert_eq!(reg.fail_closed_since_ms(), Some(corrupt_at));
        assert_eq!(reg.get_at(&gid1, &owner_hex, corrupt_at), Some(u64::MAX));

        // Pre-corruption unfloored owner card (issued_at <= corrupt_at) MUST NOT reseed.
        let pre_corrupt_card = card_for(&gid1, &owner_hex, 3, corrupt_at, &owner, None, None);
        assert!(!reg.record_from_verified_card(
            &pre_corrupt_card,
            true,
            false,
            false,
            corrupt_at + 10,
            |_, _| true,
        ));
        assert_eq!(
            reg.get_at(&gid1, &owner_hex, corrupt_at + 10),
            Some(u64::MAX)
        );

        let older_card = card_for(&gid1, &owner_hex, 3, corrupt_at - 1_000, &owner, None, None);
        assert!(!reg.record_from_verified_card(
            &older_card,
            true,
            false,
            false,
            corrupt_at + 10,
            |_, _| true,
        ));
        assert_eq!(
            reg.get_at(&gid1, &owner_hex, corrupt_at + 10),
            Some(u64::MAX)
        );

        // Post-corruption unfloored owner card (issued_at > corrupt_at) reseeds (gid1, owner).
        let post_corrupt_card = card_for(&gid1, &owner_hex, 4, corrupt_at + 1, &owner, None, None);
        assert!(reg.record_from_verified_card(
            &post_corrupt_card,
            true,
            false,
            false,
            corrupt_at + 20,
            |_, _| true,
        ));
        assert_eq!(reg.get_at(&gid1, &owner_hex, corrupt_at + 20), None);
        assert_eq!(
            reg.get_at(&gid2, &owner_hex, corrupt_at + 20),
            Some(u64::MAX)
        );

        // Floored owner card reseeds (gid2, owner) with its floor even if issued_at <= corrupt_at.
        let floored_card = card_for(
            &gid2,
            &owner_hex,
            7,
            corrupt_at - 500,
            &owner,
            None,
            Some(7),
        );
        assert!(reg.record_from_verified_card(
            &floored_card,
            true,
            false,
            false,
            corrupt_at + 30,
            |_, _| true,
        ));
        assert_eq!(reg.get_at(&gid2, &owner_hex, corrupt_at + 30), Some(7));

        // Stranger unpinned unfloored cards cannot grow reseeded_owners past per-owner cap.
        let mut small = DelegationFloorRegister::new(8, 3);
        small.fail_closed_unknown_floors = true;
        small.fail_closed_since_ms = Some(corrupt_at);
        for i in 0..10u8 {
            let g = format!("{i:02x}").repeat(32);
            let card = card_for(
                &g,
                &stranger_hex,
                1,
                corrupt_at + 1 + u64::from(i),
                &stranger,
                None,
                None,
            );
            let _ = small.record_from_verified_card(
                &card,
                true,
                false,
                false,
                corrupt_at + 100 + u64::from(i),
                |_, _| false,
            );
        }
        assert_eq!(small.reseeded_owner_count(), 3);

        // Fail-closed expires automatically at corrupt_at + FLOOR_REGISTER_TTL_MS.
        let after_ttl = corrupt_at + FLOOR_REGISTER_TTL_MS;
        assert!(!reg.is_fail_closed_at(after_ttl));
        assert_eq!(reg.get_at(&gid3, &owner_hex, after_ttl), None);

        reg.save_to(&path).await.unwrap();
        let reloaded_expired = DelegationFloorRegister::load_from_at(&path, after_ttl).await;
        assert!(!reloaded_expired.is_fail_closed());
        assert_eq!(reloaded_expired.reseeded_owner_count(), 0);
        assert_eq!(reloaded_expired.get_at(&gid3, &owner_hex, after_ttl), None);
    }

    #[test]
    fn owner_offline_delegation_caps_enforced_even_on_pinned_insert_and_cached_owner_certified() {
        let owner = AgentKeypair::generate().unwrap();
        let admin = AgentKeypair::generate().unwrap();
        let owner_hex = agent_hex(&owner);
        let admin_hex = agent_hex(&admin);
        let revocations = RevocationSet::new();

        // Caps apply on every insert path, including when inserting a pinned group
        // after previously pinned groups became unpinned.
        let mut reg = DelegationFloorRegister::new(4, 2);
        let g1 = "a1".repeat(32);
        let g2 = "a2".repeat(32);
        let g3 = "a3".repeat(32);
        let g4 = "a4".repeat(32);
        let pinned_g = "a5".repeat(32);
        // Initially g1..g4 are pinned, so all 4 are stored.
        for (idx, g) in [&g1, &g2, &g3, &g4].iter().enumerate() {
            assert!(reg.record(g, &owner_hex, 1, TEST_NOW_MS + idx as u64, |_, _| true));
        }
        assert_eq!(reg.owner_entry_count(&owner_hex), 4);
        // Now only pinned_g is pinned; inserting pinned_g still enforces caps on g1..g4.
        assert!(
            reg.record(&pinned_g, &owner_hex, 2, TEST_NOW_MS + 10, |g, _| g
                == pinned_g)
        );
        assert_eq!(reg.get(&pinned_g, &owner_hex), Some(2));
        assert_eq!(reg.owner_entry_count(&owner_hex), 3); // pinned_g + 2 newest unpinned (g3, g4)
        assert_eq!(reg.get(&g1, &owner_hex), None);
        assert_eq!(reg.get(&g2, &owner_hex), None);
        assert_eq!(reg.get(&g3, &owner_hex), Some(1));
        assert_eq!(reg.get(&g4, &owner_hex), Some(1));

        // Cached signed OwnerCertified card refuses incoming delegation even if
        // incoming card self-declares RequestAccess.
        let gid = "b7".repeat(32);
        let mut cached_home = card_for(&gid, &owner_hex, 2, TEST_NOW_MS, &owner, None, None);
        cached_home.policy_summary.admission =
            GroupAdmission::OwnerCertified(crate::identity::UserId([0x77; 32]));
        cached_home.sign(&owner).unwrap();

        let del = CardDelegation::mint(
            &owner,
            &gid,
            &admin_hex,
            2,
            TEST_NOW_MS,
            DEFAULT_DELEGATION_VALIDITY_MS,
        )
        .unwrap();
        let incoming = card_for(
            &gid,
            &owner_hex,
            3,
            TEST_NOW_MS + 1,
            &admin,
            Some(del.clone()),
            None,
        );
        let ctx = DelegationContext {
            cached_card: Some(&cached_home),
            cached_trust: Some(&CachedCardTrust::OwnerSigned),
            stub_genesis_owner: None,
        };
        assert_eq!(
            del.verify(&incoming, &ctx, TEST_NOW_MS + 1, &revocations, &reg),
            Err(DelegationFailure::Invalid)
        );
    }

    #[test]
    fn validate_card_timestamps_enforces_bounds() {
        let now = 1_700_000_000_000u64;
        assert_eq!(
            validate_card_timestamps(now, 0, now),
            Err(CardRefusal::InvalidTimestamp)
        );
        assert_eq!(
            validate_card_timestamps(now, now, now),
            Err(CardRefusal::InvalidTimestamp)
        );
        assert_eq!(
            validate_card_timestamps(now + 10, now + 5, now),
            Err(CardRefusal::InvalidTimestamp)
        );
        assert_eq!(validate_card_timestamps(now - 10_000, now, now), Ok(()));
        assert_eq!(
            validate_card_timestamps(
                now - MAX_CARD_CLOCK_SKEW_MS - 10_000,
                now - MAX_CARD_CLOCK_SKEW_MS,
                now
            ),
            Err(CardRefusal::Expired)
        );
        assert_eq!(
            validate_card_timestamps(
                now - MAX_CARD_CLOCK_SKEW_MS - 10_000,
                now - MAX_CARD_CLOCK_SKEW_MS - 1,
                now
            ),
            Err(CardRefusal::Expired)
        );
        assert_eq!(
            validate_card_timestamps(u64::MAX, u64::MAX, now),
            Err(CardRefusal::InvalidTimestamp)
        );
        assert_eq!(
            validate_card_timestamps(now, u64::MAX, now),
            Err(CardRefusal::InvalidTimestamp)
        );
        assert_eq!(
            validate_card_timestamps(now + MAX_CARD_CLOCK_SKEW_MS + 1, now + MAX_CARD_TTL_MS, now),
            Err(CardRefusal::InvalidTimestamp)
        );
        assert_eq!(
            validate_card_timestamps(now, now + MAX_CARD_TTL_MS + MAX_CARD_CLOCK_SKEW_MS + 1, now),
            Err(CardRefusal::InvalidTimestamp)
        );
        assert_eq!(
            validate_card_timestamps(now, now + MAX_CARD_TTL_MS, now),
            Ok(())
        );
    }

    #[test]
    fn member_empty_slot_requires_roster_admin() {
        let admin = AgentKeypair::generate().unwrap();
        let stranger = AgentKeypair::generate().unwrap();
        let mut admins = BTreeSet::new();
        admins.insert(agent_hex(&admin));
        let gid = "c1".repeat(32);

        let stranger_card = card_for(
            &gid,
            &agent_hex(&stranger),
            1,
            TEST_NOW_MS,
            &stranger,
            None,
            None,
        );
        assert_eq!(
            stranger_card.replacement_verdict(None, &admins),
            CardReplacement::Refused(CardRefusal::Authority)
        );

        let admin_card = card_for(&gid, &agent_hex(&admin), 1, TEST_NOW_MS, &admin, None, None);
        assert_eq!(
            admin_card.replacement_verdict(None, &admins),
            CardReplacement::Replace
        );
    }

    #[test]
    fn creation_nonce_serde_signable_bytes_and_displacement() {
        let owner = AgentKeypair::generate().unwrap();
        let delegate = AgentKeypair::generate().unwrap();
        let squatter = AgentKeypair::generate().unwrap();
        let owner_hex = agent_hex(&owner);
        let delegate_hex = agent_hex(&delegate);
        let created_at = TEST_NOW_MS - 60_000;
        let genesis = crate::groups::state_commit::GroupGenesis::new(owner_hex.clone(), created_at);
        let gid = genesis.group_id.clone();
        let nonce = genesis.creation_nonce.clone();

        // Serde round-trip: omitted when None, preserved when Some.
        let mut card = card_for(&gid, &owner_hex, 1, TEST_NOW_MS, &owner, None, None);
        card.created_at = created_at;
        let before_signable = card.signable_bytes();
        let json_none = serde_json::to_string(&card).unwrap();
        assert!(!json_none.contains("creation_nonce"));

        card.creation_nonce = Some(nonce.clone());
        assert_eq!(card.signable_bytes(), before_signable);
        let json_some = serde_json::to_string(&card).unwrap();
        assert!(json_some.contains("creation_nonce"));
        let decoded: GroupCard = serde_json::from_str(&json_some).unwrap();
        assert_eq!(decoded.creation_nonce.as_deref(), Some(nonce.as_str()));
        assert!(verify_creation_nonce(&decoded));

        // Mismatched owner fails nonce check.
        let mut wrong_owner = decoded.clone();
        wrong_owner.owner_agent_id = agent_hex(&squatter);
        assert!(!verify_creation_nonce(&wrong_owner));

        // Signable bytes unchanged means a signature created without nonce still verifies.
        let mut signed_without_nonce =
            card_for(&gid, &owner_hex, 1, TEST_NOW_MS, &owner, None, None);
        signed_without_nonce.created_at = created_at;
        signed_without_nonce.sign(&owner).unwrap();
        signed_without_nonce.creation_nonce = Some(nonce.clone());
        signed_without_nonce.verify_signature().unwrap();
        assert!(signed_without_nonce.is_genesis_proven());

        // Valid delegate passes verify_creation_nonce using owner_agent_id (not signer).
        let del = CardDelegation::mint(
            &owner,
            &gid,
            &delegate_hex,
            1,
            TEST_NOW_MS,
            DEFAULT_DELEGATION_VALIDITY_MS,
        )
        .unwrap();
        let mut delegate_card = card_for(
            &gid,
            &owner_hex,
            2,
            TEST_NOW_MS + 1,
            &delegate,
            Some(del),
            None,
        );
        delegate_card.created_at = created_at;
        delegate_card.creation_nonce = Some(nonce.clone());
        delegate_card.sign(&delegate).unwrap();
        assert!(verify_creation_nonce(&delegate_card));

        // Proven owner card displaces unproven squatter even with lower revision and huge step.
        let revocations = RevocationSet::default();
        let floors = DelegationFloorRegister::default();
        let mut squatter_card = card_for(
            &gid,
            &agent_hex(&squatter),
            10_000_000,
            TEST_NOW_MS + 5,
            &squatter,
            None,
            None,
        );
        squatter_card.created_at = created_at;
        squatter_card.sign(&squatter).unwrap();
        assert!(!squatter_card.is_genesis_proven());

        let verdict = signed_without_nonce.replacement_verdict_with_delegation(
            Some(&squatter_card),
            Some(&CachedCardTrust::OwnerSigned),
            None,
            TEST_NOW_MS + 10,
            &revocations,
            &floors,
        );
        assert_eq!(verdict.replacement, CardReplacement::Replace);
        assert_eq!(verdict.admitted_trust, Some(CachedCardTrust::OwnerSigned));

        // Proven delegate card also displaces unproven squatter.
        let del_verdict = delegate_card.replacement_verdict_with_delegation(
            Some(&squatter_card),
            Some(&CachedCardTrust::OwnerSigned),
            None,
            TEST_NOW_MS + 10,
            &revocations,
            &floors,
        );
        assert_eq!(del_verdict.replacement, CardReplacement::Replace);
        assert!(matches!(
            del_verdict.admitted_trust,
            Some(CachedCardTrust::Delegated { .. })
        ));

        // Monotonic proof: missing creation_nonce cannot downgrade an already-proven card.
        let mut unproven_update =
            card_for(&gid, &owner_hex, 5, TEST_NOW_MS + 20, &owner, None, None);
        unproven_update.created_at = created_at;
        unproven_update.sign(&owner).unwrap();
        assert!(!unproven_update.is_genesis_proven());
        let mono_verdict = unproven_update.replacement_verdict_with_delegation(
            Some(&signed_without_nonce),
            Some(&CachedCardTrust::OwnerSigned),
            None,
            TEST_NOW_MS + 25,
            &revocations,
            &floors,
        );
        assert_eq!(
            mono_verdict.replacement,
            CardReplacement::Refused(CardRefusal::Authority)
        );
    }

    #[test]
    fn same_owner_proven_older_card_cannot_roll_back_newer_unproven_card() {
        let owner = AgentKeypair::generate().unwrap();
        let owner_hex = agent_hex(&owner);
        let created_at = TEST_NOW_MS - 1_000;
        let nonce = "cc".repeat(32);
        let gid = crate::groups::state_commit::GroupGenesis::derive_group_id(
            &owner_hex, created_at, &nonce,
        );
        let revocations = RevocationSet::default();
        let floors = DelegationFloorRegister::default();

        let mut newer_unproven =
            card_for(&gid, &owner_hex, 5, TEST_NOW_MS + 20, &owner, None, None);
        newer_unproven.created_at = created_at;
        newer_unproven.sign(&owner).unwrap();
        assert!(!newer_unproven.is_genesis_proven());

        let mut older_proven = card_for(&gid, &owner_hex, 2, TEST_NOW_MS + 5, &owner, None, None);
        older_proven.created_at = created_at;
        older_proven.creation_nonce = Some(nonce.clone());
        older_proven.sign(&owner).unwrap();
        assert!(older_proven.is_genesis_proven());

        let rollback = older_proven.replacement_verdict_with_delegation(
            Some(&newer_unproven),
            Some(&CachedCardTrust::OwnerSigned),
            None,
            TEST_NOW_MS + 25,
            &revocations,
            &floors,
        );
        assert_eq!(rollback.replacement, CardReplacement::Stale);

        let mut equal_proven = card_for(&gid, &owner_hex, 5, TEST_NOW_MS + 20, &owner, None, None);
        equal_proven.created_at = created_at;
        equal_proven.creation_nonce = Some(nonce);
        equal_proven.sign(&owner).unwrap();
        let upgrade = equal_proven.replacement_verdict_with_delegation(
            Some(&newer_unproven),
            Some(&CachedCardTrust::OwnerSigned),
            None,
            TEST_NOW_MS + 25,
            &revocations,
            &floors,
        );
        assert_eq!(upgrade.replacement, CardReplacement::Replace);
        assert_eq!(upgrade.admitted_trust, Some(CachedCardTrust::OwnerSigned));
    }
}
