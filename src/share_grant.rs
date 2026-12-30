//! ShareGrant (ADR-0070 §2, slice 3): an owner-signed, scoped, expiring and
//! revocable grant that lets another human (or a user-less agent) reach a
//! chosen subset of the owner's agents.
//!
//! # Model
//!
//! A [`ShareGrant`] names the owner (grantor), the grantee
//! ([`Grantee::User`] or [`Grantee::Agent`]), a non-empty sorted set of the
//! owner's agents, a non-empty capability set ([`ShareCap`]), and a
//! `[not_before, expiry)` validity window. It is signed with the OWNER user
//! key over a domain-separated canonical encoding ([`ShareGrant::signed_bytes`]).
//! Authority is the owner key only: a daemon honours a grant only when the
//! grant's owner is its own local owner, and only for its own agent.
//!
//! # Delivery
//!
//! The owner install delivers a grant as a durable typed DM
//! (`x0x-sharegrant-v1\0` ‖ bincode) to the grantee's agents and to each
//! shared agent's daemon. The receiving handler verifies the grant, stores
//! it, and only then completes the DM — so the durable v2 ACK is released
//! only once the grant is persisted. A malformed, forged, expired or
//! unrelated grant completes with `Err`: the ACK is withheld, nothing is
//! stored, and the bytes never reach generic DM consumers (the typed route
//! owns the prefix). The exception is a grant the recipient will never
//! store, from a sender it accepts: that is answered with a typed refusal
//! ([`refusal`]) and not retried. A recipient that does not ACK is queued in the durable
//! owner-side redelivery outbox ([`outbox`], #926) and retried until it ACKs,
//! the grant is revoked, or the entry expires.
//!
//! # Storage
//!
//! [`ShareGrantStore`] keeps two roles in one file (`share-grants.bin`,
//! written durably — temp, fsync, rename, dir fsync — with mode 0600): **issued** grants (signed by this
//! install's owner — the set enforcement reads) and **received** grants
//! (this install is the grantee; informational). The `supersedes` links of
//! renewals are in a second file ([`supersedes::SHARE_GRANT_LINKS_FILE`]).
//!
//! # Fallback
//!
//! Unknown, not-yet-valid, expired, revoked, malformed or wrong-owner
//! grants evaluate as if no grant existed.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;

use ant_quic::crypto::raw_public_keys::pqc::{
    sign_with_ml_dsa, verify_with_ml_dsa, MlDsaPublicKey, MlDsaSignature,
};
use serde::{Deserialize, Serialize};

use tokio::sync::RwLock;

use crate::contacts::ContactStore;
use crate::dm_inbox::{
    AuthenticatedMachineBindings, DmTypedPayload, DmTypedPayloadCompletion,
    DmTypedPayloadCompletionResult,
};
use crate::identity::{AgentId, MachineId, UserId, UserKeypair};
use crate::owner_trust::OwnerTrust;
use crate::revocation::RevocationSet;
use crate::DiscoveredAgent;

use refusal::GrantReceiveError;
pub use refusal::{GrantRefusal, GrantSendError, RefusedGrantDelivery};
use supersedes::SignedSupersedes;

/// Versioned, NUL-terminated DM prefix of a share-grant delivery.
pub const SHARE_GRANT_DM_PREFIX: &[u8] = b"x0x-sharegrant-v1\0";

/// Domain separation for the owner signature.
const SHARE_GRANT_SIG_DOMAIN: &[u8] = b"x0x-sharegrant-sig-v1";

/// Magic of the on-disk grant store.
const STORE_MAGIC: &[u8; 4] = b"X0SG";

/// Store file name in the daemon data dir.
pub const SHARE_GRANT_STORE_FILE: &str = "share-grants.bin";

/// Upper bound on one encoded grant (well above a real grant: two ML-DSA-65
/// blobs are ~5.3 KB, 64 agents are 2 KB).
pub const MAX_SHARE_GRANT_BYTES: usize = 32 * 1024;

/// Maximum agents one grant may cover.
pub const MAX_GRANT_AGENTS: usize = 64;

/// Maximum ports in one `Connect` capability.
pub const MAX_GRANT_PORTS: usize = 64;

/// Maximum grants held per role; beyond it expired grants (and revoked
/// received grants) are pruned and a still-full store refuses new grants.
pub const MAX_STORED_GRANTS: usize = 1024;
/// Maximum received grants retained per foreign grantor (`grant.owner`).
pub const MAX_RECEIVED_GRANTS_PER_OWNER: usize = 32;
/// Maximum stranger-origin received grants retained across all foreign
/// grantors inside [`MAX_STORED_GRANTS`], reserving the remaining capacity
/// for accepted/trusted grantors.
pub const MAX_STRANGER_RECEIVED_GRANTS: usize = 256;

/// Upper bound on recently evicted revoked received `(grant_id, owner)` pairs
/// remembered for the async `grant.revoked` bridge.
const MAX_EVICTED_REVOKED_RECEIVED: usize = MAX_STORED_GRANTS;

/// Maximum byte length of a `Data` capability's `group` or `store` field.
pub const MAX_GRANT_DATA_FIELD_BYTES: usize = 128;

/// The longest validity window (`expiry - not_before`) of a share grant:
/// 90 days (D35, A03 paragraph of 14 Nov 2026, #1350). A longer grant is
/// refused when it is signed and when a store accepts it. An owner keeps
/// access going with [`Agent::renew_share_grant`](crate::Agent::renew_share_grant).
pub const MAX_SHARE_GRANT_LIFETIME_SECS: u64 = 90 * 24 * 60 * 60;

/// How far a grant's `not_before` may lie ahead of the accepting daemon's
/// clock, for clock skew only (A03 paragraph of 14 Nov 2026, #1350
/// follow-up). Without this bound an owner could sign a chain of future
/// grants, each within [`MAX_SHARE_GRANT_LIFETIME_SECS`], and hand out
/// access for years in one go. With it, access lasts at most
/// [`MAX_SHARE_GRANT_LIFETIME_SECS`] plus this allowance past the moment a
/// daemon accepts the grant; longer access needs a renewal signed later, by
/// an owner that is still online.
pub const MAX_SHARE_GRANT_START_LEAD_SECS: u64 = 600;

/// An own agent skipped during automatic own-daemon grant resolution, with the
/// machine-readable reason why it was not included.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedOwnAgent {
    /// Hex-encoded 32-byte agent id.
    pub agent_id: String,
    /// Why this candidate was excluded (`"revoked"`, `"rider_excluded"`,
    /// `"certificate_not_in_cache"`, or `"local_agent_not_certified"`).
    pub reason: String,
}

/// Result of resolving this owner's grantable daemon agents for
/// `all_own_agents`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OwnGrantAgentsResolution {
    /// Certified, non-revoked own daemon agent ids suitable for `grant.agents`.
    pub agents: Vec<AgentId>,
    /// Own candidates from the owner roster or local daemon that were excluded.
    pub skipped: Vec<SkippedOwnAgent>,
}

/// Who a grant is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Grantee {
    /// Every agent whose `AgentCertificate` chains to this user.
    User(UserId),
    /// Exactly this agent (for a grantee with no user identity).
    Agent(AgentId),
}

/// One capability a grant confers on the covered agents.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ShareCap {
    /// DMs to a shared agent are accepted (`Unknown` → `Accept`).
    Dm,
    /// `principal = "grant"` exec ACL entries may match.
    Exec,
    /// `principal = "grant"` connect ACL entries may match, for these
    /// loopback target ports only.
    Connect {
        /// Sorted, unique, non-zero ports.
        ports: Vec<u16>,
    },
    /// The grantee may seed groups for shared agents without a contact
    /// entry. Never satisfies `GroupAdmission::OwnerCertified` (Home).
    GroupInvite,
    /// ADR-0073 calling: the holder may ring the granted agents (inbound
    /// call gate only, `Agent::call_gate_inbound`; opens no stream).
    Call,
    /// Issue #1094: access to ONE named store of ONE group without group
    /// membership — "share the data, not the group". `group` is the
    /// STABLE group id, `store` the store name (`"scratch"` for the
    /// scratch store). Minted and evaluated here; the remote read/write
    /// surface that consumes it is the A4 sharing-completeness slice.
    Data {
        /// Stable group id the store belongs to.
        group: String,
        /// Store name within the group (e.g. `"scratch"`).
        store: String,
        /// Conferred access level.
        access: DataAccess,
    },
}

pub use x0x_api::harness::DataAccess;

impl ShareCap {
    fn tag(&self) -> u8 {
        match self {
            Self::Dm => 1,
            Self::Exec => 2,
            Self::Connect { .. } => 3,
            Self::GroupInvite => 4,
            Self::Call => 5,
            Self::Data { .. } => 6,
        }
    }
}

/// An owner-signed share grant (ADR-0070 §2).
///
/// `owner_public_key` is carried so the grant verifies from its own bytes;
/// `owner` must equal its hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareGrant {
    /// Random grant id.
    pub grant_id: [u8; 32],
    /// The grantor; the signer.
    pub owner: UserId,
    /// The grantor's ML-DSA-65 public key.
    pub owner_public_key: Vec<u8>,
    /// Who the grant is for.
    pub grantee: Grantee,
    /// Non-empty, sorted, unique subset of the owner's agents.
    pub agents: Vec<AgentId>,
    /// Non-empty capability set; at most one `Connect`.
    pub caps: BTreeSet<ShareCap>,
    /// Unix seconds; valid from here (inclusive).
    pub not_before: u64,
    /// Unix seconds; valid until here (exclusive). Mandatory.
    pub expiry: u64,
    /// ML-DSA-65 signature by the owner key over [`Self::signed_bytes`].
    pub signature: Vec<u8>,
}

/// Why a grant was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ShareGrantError {
    /// Structurally invalid (empty agents/caps, bad ports, bad window, …).
    #[error("invalid share grant: {0}")]
    Invalid(String),
    /// The signature or owner key does not verify.
    #[error("share grant signature invalid: {0}")]
    BadSignature(String),
    /// Wire bytes are not a canonical encoded grant.
    #[error("malformed share grant: {0}")]
    Malformed(String),
    /// The grant is past its expiry.
    #[error("share grant expired")]
    Expired,
    /// The grant is neither signed by this install's owner nor addressed to
    /// this install.
    #[error("share grant is not for this install")]
    NotForUs,
    /// Same id already held with different content.
    #[error("a different share grant with this id is already held")]
    Conflict,
    /// The store is full, unreadable, or could not be written.
    ///
    /// It is also the error of a poisoned store (issue #1101): a durable
    /// write crossed the atomic rename but could not be synced. Then the
    /// new state IS on disk and memory matches it, but the store refuses
    /// further writes until a fresh load.
    /// [`ShareGrantStore::poisoned_reason`] tells this case apart.
    #[error("share grant store: {0}")]
    Store(String),
}

/// The refusals of a poisoned grant store (issue #1101). They reuse
/// [`ShareGrantError::Store`], so the public enum gets no new variant in a
/// patch release, and the HTTP mapping stays 503.
///
/// This write crossed the rename but its directory sync failed: the grant
/// is applied and held, but not confirmed durable.
fn poisoned_by_this_write(reason: &str) -> ShareGrantError {
    ShareGrantError::Store(format!(
        "poisoned (state replaced but not durable): {reason}"
    ))
}

/// An earlier write poisoned the store. `held` says whether this exact
/// grant is in memory (for example, a sender retry of the grant whose
/// write poisoned the store). A refusal never says a held grant is absent,
/// and never says an absent grant was applied (#1322 review P3).
fn poisoned_by_earlier_write(reason: &str, held: bool) -> ShareGrantError {
    ShareGrantError::Store(if held {
        format!(
            "poisoned: this grant is held, but the store refuses writes because an \
             earlier write is not confirmed durable ({reason})"
        )
    } else {
        format!(
            "poisoned: this grant is refused and not stored, because an earlier write \
             is not confirmed durable ({reason})"
        )
    })
}

/// A refused store or outbox write, with whether its state is still held
/// (issue #1101, #1322 review P3). `held` is true when the change is in
/// memory and in the file but not confirmed durable. Callers use it so
/// that they never describe held state as absent. Crate-private: the
/// public `accept` and `enqueue` keep their error types.
#[derive(Debug)]
pub(crate) struct WriteRefusal<E> {
    /// The public error.
    pub(crate) error: E,
    /// The refused change is held in memory (and in the file).
    pub(crate) held: bool,
    /// The final refusal to tell the sender, where `error` does not say it.
    pub(crate) refusal: Option<GrantRefusal>,
}

fn store_full(cap: &str) -> WriteRefusal<ShareGrantError> {
    WriteRefusal {
        error: ShareGrantError::Store(cap.into()),
        held: false,
        refusal: Some(GrantRefusal::RecipientStoreFull),
    }
}

fn revoked_grant() -> WriteRefusal<ShareGrantError> {
    WriteRefusal {
        error: ShareGrantError::Invalid("share grant is revoked; not stored".into()),
        held: false,
        refusal: Some(GrantRefusal::Revoked),
    }
}

impl WriteRefusal<ShareGrantError> {
    /// `start_reached` is false for a grant that starts too far ahead of this
    /// clock; a later delivery of it can still be accepted.
    fn into_receive_error(self, start_reached: bool) -> GrantReceiveError {
        let refusal = self.refusal.or(match &self.error {
            ShareGrantError::Conflict => Some(GrantRefusal::Conflict),
            ShareGrantError::BadSignature(_) => Some(GrantRefusal::Invalid),
            ShareGrantError::Invalid(_) if start_reached => Some(GrantRefusal::Invalid),
            // `NotForUs` can change when this install gets its owner key,
            // `Expired` is judged by this clock, and `Store` is local I/O.
            _ => None,
        });
        GrantReceiveError {
            reason: self.error.to_string(),
            refusal,
        }
    }
}

impl<E> From<E> for WriteRefusal<E> {
    /// A refusal that left nothing behind.
    fn from(error: E) -> Self {
        Self {
            error,
            held: false,
            refusal: None,
        }
    }
}

impl ShareGrant {
    /// Canonical, domain-separated bytes the owner signs. Fixed-width fields
    /// and explicit counts: no two distinct grants share an encoding.
    #[must_use]
    pub fn signed_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            SHARE_GRANT_SIG_DOMAIN.len() + 32 + 32 + 8 + self.owner_public_key.len() + 33 + 64,
        );
        out.extend_from_slice(SHARE_GRANT_SIG_DOMAIN);
        out.extend_from_slice(&self.grant_id);
        out.extend_from_slice(self.owner.as_bytes());
        out.extend_from_slice(&(self.owner_public_key.len() as u64).to_le_bytes());
        out.extend_from_slice(&self.owner_public_key);
        match &self.grantee {
            Grantee::User(user) => {
                out.push(1);
                out.extend_from_slice(user.as_bytes());
            }
            Grantee::Agent(agent) => {
                out.push(2);
                out.extend_from_slice(agent.as_bytes());
            }
        }
        out.extend_from_slice(&(self.agents.len() as u32).to_le_bytes());
        for agent in &self.agents {
            out.extend_from_slice(agent.as_bytes());
        }
        out.extend_from_slice(&(self.caps.len() as u32).to_le_bytes());
        for cap in &self.caps {
            out.push(cap.tag());
            match cap {
                ShareCap::Connect { ports } => {
                    out.extend_from_slice(&(ports.len() as u32).to_le_bytes());
                    for port in ports {
                        out.extend_from_slice(&port.to_le_bytes());
                    }
                }
                ShareCap::Data {
                    group,
                    store,
                    access,
                } => {
                    out.extend_from_slice(&(group.len() as u32).to_le_bytes());
                    out.extend_from_slice(group.as_bytes());
                    out.extend_from_slice(&(store.len() as u32).to_le_bytes());
                    out.extend_from_slice(store.as_bytes());
                    out.push(match access {
                        DataAccess::Ro => 1,
                        DataAccess::Rw => 2,
                    });
                }
                // Payload-free caps: the tag byte above is their whole
                // encoding. A new variant with a payload must get its own
                // arm, or its fields would be left out of the signed bytes.
                ShareCap::Dm | ShareCap::Exec | ShareCap::GroupInvite | ShareCap::Call => {}
            }
        }
        out.extend_from_slice(&self.not_before.to_le_bytes());
        out.extend_from_slice(&self.expiry.to_le_bytes());
        out
    }

    /// Structural checks (no crypto): non-empty sorted unique agents within
    /// the cap, non-empty caps with at most one `Connect` whose ports are
    /// sorted, unique, non-zero and bounded, `not_before < expiry`, and no
    /// self-grant (`grantee` is not the owner, nor one of the shared agents).
    ///
    /// # Errors
    /// [`ShareGrantError::Invalid`] naming the problem.
    pub fn validate(&self) -> Result<(), ShareGrantError> {
        let invalid = |m: &str| Err(ShareGrantError::Invalid(m.to_string()));
        if self.agents.is_empty() {
            return invalid("agents must not be empty");
        }
        if self.agents.len() > MAX_GRANT_AGENTS {
            return invalid("too many agents");
        }
        if self.agents.windows(2).any(|w| w[0].0 >= w[1].0) {
            return invalid("agents must be sorted and unique");
        }
        if self.caps.is_empty() {
            return invalid("caps must not be empty");
        }
        let mut connect_caps = 0usize;
        for cap in &self.caps {
            if let ShareCap::Connect { ports } = cap {
                connect_caps += 1;
                if ports.is_empty() || ports.len() > MAX_GRANT_PORTS {
                    return invalid("connect ports must be non-empty and bounded");
                }
                if ports.contains(&0) || ports.windows(2).any(|w| w[0] >= w[1]) {
                    return invalid("connect ports must be sorted, unique and non-zero");
                }
            }
            if let ShareCap::Data { group, store, .. } = cap {
                if group.is_empty() || store.is_empty() {
                    return invalid("data group and store must not be empty");
                }
                if group.len() > MAX_GRANT_DATA_FIELD_BYTES
                    || store.len() > MAX_GRANT_DATA_FIELD_BYTES
                {
                    return invalid("data group and store must be bounded");
                }
                if group.contains('/') || store.contains('/') {
                    return invalid("data group and store must not contain '/'");
                }
            }
        }
        if connect_caps > 1 {
            return invalid("at most one connect capability");
        }
        if self.not_before >= self.expiry {
            return invalid("not_before must be before expiry");
        }
        match self.grantee {
            Grantee::User(user) if user == self.owner => {
                return invalid("an owner cannot grant to itself");
            }
            Grantee::Agent(agent) if self.agents.contains(&agent) => {
                return invalid("a shared agent cannot be its own grantee");
            }
            _ => {}
        }
        Ok(())
    }

    /// The lifetime rule (#1350): `expiry - not_before` is at most
    /// [`MAX_SHARE_GRANT_LIFETIME_SECS`].
    ///
    /// It is not part of [`Self::validate`], so a grant stored before the
    /// rule existed still loads and runs to its own expiry. New grants meet
    /// it at [`Self::sign`] and at [`ShareGrantStore::accept`].
    ///
    /// # Errors
    /// [`ShareGrantError::Invalid`] when the window is longer.
    pub fn check_lifetime(&self) -> Result<(), ShareGrantError> {
        if self.expiry.saturating_sub(self.not_before) > MAX_SHARE_GRANT_LIFETIME_SECS {
            return Err(ShareGrantError::Invalid(format!(
                "grant lifetime exceeds the maximum of {MAX_SHARE_GRANT_LIFETIME_SECS} seconds (90 days); renew the grant instead"
            )));
        }
        Ok(())
    }

    /// The start rule (#1350 follow-up): `not_before` is at most
    /// [`MAX_SHARE_GRANT_START_LEAD_SECS`] after `now_unix`. Checked in
    /// [`ShareGrantStore::accept`], which issue and receipt both go through;
    /// a held grant is not checked again.
    ///
    /// # Errors
    /// [`ShareGrantError::Invalid`] when the grant starts later.
    pub fn check_start(&self, now_unix: u64) -> Result<(), ShareGrantError> {
        if self.not_before > now_unix.saturating_add(MAX_SHARE_GRANT_START_LEAD_SECS) {
            return Err(ShareGrantError::Invalid(format!(
                "grant starts more than {MAX_SHARE_GRANT_START_LEAD_SECS} seconds in the future; \
                 issue it when it should start"
            )));
        }
        Ok(())
    }

    /// Full verification: [`Self::validate`], the owner key hashes to
    /// `owner`, and the signature verifies over [`Self::signed_bytes`].
    ///
    /// # Errors
    /// [`ShareGrantError::Invalid`] or [`ShareGrantError::BadSignature`].
    pub fn verify(&self) -> Result<(), ShareGrantError> {
        self.validate()?;
        let key = MlDsaPublicKey::from_bytes(&self.owner_public_key)
            .map_err(|_| ShareGrantError::BadSignature("invalid owner public key".into()))?;
        if UserId::from_public_key(&key) != self.owner {
            return Err(ShareGrantError::BadSignature(
                "owner public key does not match owner".into(),
            ));
        }
        let signature = MlDsaSignature::from_bytes(&self.signature)
            .map_err(|e| ShareGrantError::BadSignature(format!("signature format: {e:?}")))?;
        verify_with_ml_dsa(&key, &self.signed_bytes(), &signature)
            .map_err(|e| ShareGrantError::BadSignature(format!("{e:?}")))
    }

    /// Build and sign a grant with the owner key. Agents are sorted and
    /// de-duplicated; `Connect` ports are sorted, de-duplicated and merged
    /// into one capability.
    ///
    /// # Errors
    /// [`ShareGrantError::Invalid`] if the result fails [`Self::validate`]
    /// or [`Self::check_lifetime`], or [`ShareGrantError::BadSignature`] if
    /// signing fails.
    pub fn sign(
        owner_key: &UserKeypair,
        grant_id: [u8; 32],
        grantee: Grantee,
        agents: Vec<AgentId>,
        caps: Vec<ShareCap>,
        not_before: u64,
        expiry: u64,
    ) -> Result<Self, ShareGrantError> {
        let mut agents = agents;
        agents.sort_by_key(|a| a.0);
        agents.dedup();
        let mut ports: BTreeSet<u16> = BTreeSet::new();
        let mut has_connect = false;
        let mut set = BTreeSet::new();
        for cap in caps {
            match cap {
                ShareCap::Connect { ports: p } => {
                    has_connect = true;
                    ports.extend(p);
                }
                other => {
                    set.insert(other);
                }
            }
        }
        if has_connect {
            set.insert(ShareCap::Connect {
                ports: ports.into_iter().collect(),
            });
        }
        let mut grant = Self {
            grant_id,
            owner: owner_key.user_id(),
            owner_public_key: owner_key.public_key().as_bytes().to_vec(),
            grantee,
            agents,
            caps: set,
            not_before,
            expiry,
            signature: Vec::new(),
        };
        grant.validate()?;
        grant.check_lifetime()?;
        let signature = sign_with_ml_dsa(owner_key.secret_key(), &grant.signed_bytes())
            .map_err(|e| ShareGrantError::BadSignature(format!("signing failed: {e:?}")))?;
        grant.signature = signature.as_bytes().to_vec();
        Ok(grant)
    }

    /// Whether `now_unix` is inside `[not_before, expiry)`.
    #[must_use]
    pub fn is_active_at(&self, now_unix: u64) -> bool {
        self.not_before <= now_unix && now_unix < self.expiry
    }

    /// Hex grant id.
    #[must_use]
    pub fn id_hex(&self) -> String {
        hex::encode(self.grant_id)
    }

    /// Typed DM payload: `SHARE_GRANT_DM_PREFIX ‖ bincode(grant)`.
    ///
    /// # Errors
    /// [`ShareGrantError::Malformed`] on encode failure.
    pub fn to_dm_payload(&self) -> Result<Vec<u8>, ShareGrantError> {
        let body = bincode::serialize(self)
            .map_err(|e| ShareGrantError::Malformed(format!("encode: {e}")))?;
        let mut out = Vec::with_capacity(SHARE_GRANT_DM_PREFIX.len() + body.len());
        out.extend_from_slice(SHARE_GRANT_DM_PREFIX);
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Strictly decode a typed DM payload: the prefix, a size bound, and a
    /// canonical bincode body (re-encoding must reproduce it exactly, so
    /// trailing or non-canonical bytes are refused). Verification is a
    /// separate step ([`Self::verify`]).
    ///
    /// # Errors
    /// [`ShareGrantError::Malformed`].
    pub fn from_dm_payload(payload: &[u8]) -> Result<Self, ShareGrantError> {
        Self::from_dm_payload_inner(payload, true)
    }

    /// Decode a typed DM payload without logging or incrementing
    /// `wire_compat` unknown-variant counters.
    ///
    /// Use in local/speculative classifiers where user text starting with
    /// `x0x-sharegrant-v1\0` may be probed alongside real grant frames.
    ///
    /// # Errors
    /// [`ShareGrantError::Malformed`].
    pub fn from_dm_payload_quiet(payload: &[u8]) -> Result<Self, ShareGrantError> {
        Self::from_dm_payload_inner(payload, false)
    }

    fn from_dm_payload_inner(
        payload: &[u8],
        report_unknown: bool,
    ) -> Result<Self, ShareGrantError> {
        let body = payload
            .strip_prefix(SHARE_GRANT_DM_PREFIX)
            .ok_or_else(|| ShareGrantError::Malformed("missing prefix".into()))?;
        if body.len() > MAX_SHARE_GRANT_BYTES {
            return Err(ShareGrantError::Malformed("oversized".into()));
        }
        // #1604: an unknown `Grantee` or `ShareCap` variant is counted and
        // logged by `wire_compat` on live decode; speculative classifiers
        // pass `report_unknown = false`.
        let grant: Self = strict_decode(body, MAX_SHARE_GRANT_BYTES as u64).map_err(|e| {
            if report_unknown {
                ShareGrantError::Malformed(format!(
                    "decode: {}",
                    crate::wire_compat::classify_bincode("ShareGrant", &e)
                ))
            } else {
                ShareGrantError::Malformed(format!("decode: {e}"))
            }
        })?;
        let canonical = bincode::serialize(&grant)
            .map_err(|e| ShareGrantError::Malformed(format!("re-encode: {e}")))?;
        if canonical != body {
            return Err(ShareGrantError::Malformed("non-canonical encoding".into()));
        }
        Ok(grant)
    }

    /// Lifecycle status at `now_unix`, given whether it is revoked.
    #[must_use]
    pub fn status_at(&self, now_unix: u64, revoked: bool) -> &'static str {
        if revoked {
            "revoked"
        } else if now_unix < self.not_before {
            "not_yet_valid"
        } else if now_unix >= self.expiry {
            "expired"
        } else {
            "active"
        }
    }

    /// REST/CLI view (hex ids; no key or signature bytes).
    #[must_use]
    pub fn to_view(&self, now_unix: u64, revoked: bool) -> serde_json::Value {
        let grantee = match self.grantee {
            Grantee::User(user) => serde_json::json!({ "user": hex::encode(user.as_bytes()) }),
            Grantee::Agent(agent) => {
                serde_json::json!({ "agent": hex::encode(agent.as_bytes()) })
            }
        };
        serde_json::json!({
            "grant_id": self.id_hex(),
            "owner": hex::encode(self.owner.as_bytes()),
            "grantee": grantee,
            "agents": self.agents.iter().map(|a| hex::encode(a.as_bytes())).collect::<Vec<_>>(),
            "caps": self.caps,
            "not_before": self.not_before,
            "expiry": self.expiry,
            "status": self.status_at(now_unix, revoked),
        })
    }
}

/// Which side of a grant this install holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantRole {
    /// Signed by this install's owner (enforcement reads these).
    Issued,
    /// This install is the grantee.
    Received,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct StoreFile {
    issued: Vec<ShareGrant>,
    received: Vec<ShareGrant>,
}

#[derive(Debug, Default)]
struct StoreState {
    issued: BTreeMap<[u8; 32], ShareGrant>,
    received: BTreeMap<[u8; 32], ShareGrant>,
    stranger_received_ids: std::collections::HashSet<[u8; 32]>,
    evicted_revoked_received_order: VecDeque<([u8; 32], UserId)>,
    evicted_revoked_received: HashSet<([u8; 32], UserId)>,
    reclassify_gen: u64,
    last_trusted_owners: HashSet<UserId>,
}

impl StoreState {
    /// The grant with this id, in either role.
    fn held(&self, id: &[u8; 32]) -> Option<&ShareGrant> {
        self.issued.get(id).or_else(|| self.received.get(id))
    }

    fn role(&self, role: GrantRole) -> &BTreeMap<[u8; 32], ShareGrant> {
        match role {
            GrantRole::Issued => &self.issued,
            GrantRole::Received => &self.received,
        }
    }

    fn role_mut(&mut self, role: GrantRole) -> &mut BTreeMap<[u8; 32], ShareGrant> {
        match role {
            GrantRole::Issued => &mut self.issued,
            GrantRole::Received => &mut self.received,
        }
    }

    fn record_evicted_revoked_received(&mut self, key: ([u8; 32], UserId)) {
        if !self.evicted_revoked_received.insert(key) {
            return;
        }
        while self.evicted_revoked_received_order.len() >= MAX_EVICTED_REVOKED_RECEIVED {
            if let Some(oldest) = self.evicted_revoked_received_order.pop_front() {
                self.evicted_revoked_received.remove(&oldest);
            }
        }
        self.evicted_revoked_received_order.push_back(key);
    }

    fn take_evicted_revoked_received(&mut self, key: &([u8; 32], UserId)) -> bool {
        if !self.evicted_revoked_received.remove(key) {
            return false;
        }
        if let Some(pos) = self
            .evicted_revoked_received_order
            .iter()
            .position(|entry| entry == key)
        {
            self.evicted_revoked_received_order.remove(pos);
        }
        true
    }
}

/// #1239: bounded concurrent readers for `candidates_before`. The cap
/// keeps readers queued behind a held store writer from growing the
/// blocking pool without bound; it matches the evidence runtime's reader
/// cap.
pub(crate) const SHARE_GRANT_READ_PERMITS: usize = 16;

/// Persistent store of issued and received share grants.
///
/// All in-memory access is under a short synchronous lock never held across
/// an await; writes are serialised by an async lock so snapshots reach disk
/// in order. #1239: async callers take candidate snapshots through the
/// crate-private `candidates_before`, a bounded blocking worker, so a held
/// state lock never stalls their Tokio worker.
#[derive(Debug)]
pub struct ShareGrantStore {
    path: Option<PathBuf>,
    local_agent: AgentId,
    local_owner: Option<UserId>,
    state: Arc<std::sync::RwLock<StoreState>>,
    /// Admission cap for `candidates_before`'s bounded blocking readers
    /// (#1239), reserved before each spawn.
    reads: Arc<tokio::sync::Semaphore>,
    write_lock: tokio::sync::Mutex<()>,
    /// Set when the file on disk could not be read: the store then holds
    /// nothing and refuses writes so the file is never silently replaced.
    load_error: Option<String>,
    /// Set when a durable write crossed the rename but could not be
    /// synced (issue #1101): memory still matches the advanced disk, but
    /// the durability contract is broken — the store refuses writes
    /// until a fresh `load` re-establishes ground truth. Mirrors
    /// `OwnerSyncStore`'s poison (review R5 finding 2).
    poisoned: std::sync::Mutex<Option<String>>,
    /// The verified `supersedes` link of each held renewal, by the
    /// renewal's grant id. Never held across an await.
    links: std::sync::Mutex<BTreeMap<[u8; 32], SignedSupersedes>>,
    /// Stranger inbound typed-DM ShareGrant rate limiter (8/min burst 4 per
    /// sender, 64/min burst 16 global).
    stranger_dm_limiter: crate::dm_requests::DualTokenBucketLimiter,
}

impl ShareGrantStore {
    /// An empty in-memory store (tests, or no data dir).
    #[must_use]
    pub fn in_memory(local_agent: AgentId, local_owner: Option<UserId>) -> Self {
        Self {
            path: None,
            local_agent,
            local_owner,
            state: Arc::new(std::sync::RwLock::new(StoreState::default())),
            reads: Arc::new(tokio::sync::Semaphore::new(SHARE_GRANT_READ_PERMITS)),
            write_lock: tokio::sync::Mutex::new(()),
            load_error: None,
            poisoned: std::sync::Mutex::new(None),
            links: std::sync::Mutex::new(BTreeMap::new()),
            stranger_dm_limiter:
                crate::dm_requests::DualTokenBucketLimiter::stranger_share_grant_default(),
        }
    }

    /// Check and consume a rate-limit token for an inbound ShareGrant typed DM
    /// from a non-accepted sender (`Unknown` / `AcceptWithFlag`).
    #[must_use]
    pub(crate) fn admit_stranger_dm_grant(&self, sender: AgentId) -> bool {
        self.stranger_dm_limiter.check_and_consume(sender)
    }

    /// Rebuild the in-memory stranger-origin received-grant classification by
    /// excluding only grants whose `owner` is cryptographically bound to a
    /// `Trusted` contact via a valid, unexpired, unrevoked `AgentCertificate`.
    pub fn reclassify_stranger_received(
        &self,
        contacts: &crate::contacts::ContactStore,
        discovery_cache: &std::collections::HashMap<AgentId, crate::DiscoveredAgent>,
        revocations: &crate::revocation::RevocationSet,
        now_secs: u64,
    ) {
        let mut trusted_owners = std::collections::HashSet::new();
        for contact in contacts.list() {
            if contact.trust_level != crate::contacts::TrustLevel::Trusted {
                continue;
            }
            let Some(cert) = discovery_cache
                .get(&contact.agent_id)
                .and_then(|entry| entry.agent_certificate.as_ref())
            else {
                continue;
            };
            let Ok(owner) = cert.user_id() else {
                continue;
            };
            let revoked = revocations.is_agent_revoked(&contact.agent_id);
            if crate::owner_trust::certificate_chains_to_owner(
                &owner,
                &contact.agent_id,
                cert,
                revoked,
                now_secs,
            ) {
                trusted_owners.insert(owner);
            }
        }
        let mut state = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let StoreState {
            received,
            stranger_received_ids,
            reclassify_gen,
            last_trusted_owners,
            ..
        } = &mut *state;
        *reclassify_gen = reclassify_gen.wrapping_add(1);
        *last_trusted_owners = trusted_owners;
        stranger_received_ids.clear();
        for (grant_id, grant) in received.iter() {
            if !last_trusted_owners.contains(&grant.owner) {
                stranger_received_ids.insert(*grant_id);
            }
        }
    }

    /// Load `path` (missing ⇒ empty). Every stored grant is re-verified and
    /// re-classified; one that no longer verifies is dropped. An unreadable
    /// or malformed file yields an empty store that refuses writes
    /// ([`Self::load_error`]).
    pub async fn load(path: PathBuf, local_agent: AgentId, local_owner: Option<UserId>) -> Self {
        let mut store = Self::in_memory(local_agent, local_owner);
        store.path = Some(path.clone());
        let bytes = match tokio::fs::read(&path).await {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return store,
            Err(e) => {
                store.load_error = Some(format!("read {}: {e}", path.display()));
                return store;
            }
        };
        let file = if bytes.len() >= STORE_MAGIC.len() && &bytes[..STORE_MAGIC.len()] == STORE_MAGIC
        {
            // Strict: trailing bytes after a valid body are corruption, not
            // slack — they fail closed into `load_error` like any other.
            let body = &bytes[STORE_MAGIC.len()..];
            strict_decode::<StoreFile>(body, body.len() as u64)
                .map_err(|e| format!("decode {}: {e}", path.display()))
        } else {
            Err(format!("{} missing X0SG magic", path.display()))
        };
        match file {
            Ok(file) => {
                let mut state = StoreState::default();
                for grant in file.issued.into_iter().chain(file.received) {
                    if grant.verify().is_err() {
                        continue;
                    }
                    if let Some(role) = store.classify(&grant) {
                        if role == GrantRole::Received {
                            state.stranger_received_ids.insert(grant.grant_id);
                        }
                        state.role_mut(role).insert(grant.grant_id, grant);
                    }
                }
                store.state = Arc::new(std::sync::RwLock::new(state));
                store.load_links().await;
            }
            Err(e) => {
                tracing::warn!("share-grant store unreadable, holding no grants: {e}");
                store.load_error = Some(e);
            }
        }
        store
    }

    /// The agent this daemon hosts (the only agent its grants can open).
    #[must_use]
    pub fn local_agent(&self) -> AgentId {
        self.local_agent
    }

    /// This install's owner, if any.
    #[must_use]
    pub fn local_owner(&self) -> Option<UserId> {
        self.local_owner
    }

    /// Why the on-disk store is not in force, if it is not.
    #[must_use]
    pub fn load_error(&self) -> Option<&str> {
        self.load_error.as_deref()
    }

    /// Which role a verified grant takes here, if any: `Issued` when it is
    /// signed by this install's owner, `Received` when this install's agent
    /// or owner is the grantee.
    #[must_use]
    pub fn classify(&self, grant: &ShareGrant) -> Option<GrantRole> {
        if self.local_owner == Some(grant.owner) {
            return Some(GrantRole::Issued);
        }
        match grant.grantee {
            Grantee::Agent(agent) if agent == self.local_agent => Some(GrantRole::Received),
            Grantee::User(user) if self.local_owner == Some(user) => Some(GrantRole::Received),
            _ => None,
        }
    }

    /// Test seam (x0x #1150 r7c): hold the store's state as a writer does,
    /// until the returned guard drops. Test builds only.
    #[cfg(test)]
    pub(crate) fn hold_state_for_testing(&self) -> impl Sized + '_ {
        self.write_state()
    }

    fn read_state(&self) -> std::sync::RwLockReadGuard<'_, StoreState> {
        self.state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn write_state(&self) -> std::sync::RwLockWriteGuard<'_, StoreState> {
        self.state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Snapshot of held grants in `role`.
    #[must_use]
    pub fn grants(&self, role: GrantRole) -> Vec<ShareGrant> {
        let state = self.read_state();
        match role {
            GrantRole::Issued => state.issued.values().cloned().collect(),
            GrantRole::Received => state.received.values().cloned().collect(),
        }
    }

    /// True if `(grant_id, owner)` is currently held as a received grant or was
    /// evicted from received storage for revocation before the revocation
    /// bridge processed it (consuming the remembered eviction entry so the
    /// event fires at most once).
    #[must_use]
    pub(crate) fn matches_received_for_revocation(
        &self,
        grant_id: &[u8; 32],
        owner: &UserId,
    ) -> bool {
        let key = (*grant_id, *owner);
        {
            let state = self.read_state();
            if state
                .received
                .get(grant_id)
                .is_some_and(|held| held.owner == *owner)
            {
                return true;
            }
            if !state.evicted_revoked_received.contains(&key) {
                return false;
            }
        }
        let mut state = self.write_state();
        if state
            .received
            .get(grant_id)
            .is_some_and(|held| held.owner == *owner)
        {
            return true;
        }
        state.take_evicted_revoked_received(&key)
    }

    /// The held grant `grant_id`, if it gives this install `Data` access to
    /// `(group, store)` on `agent`. A grant from this install's own owner is
    /// held as `Issued`, so both roles are read.
    pub(crate) fn data_grant_from(
        &self,
        grant_id: &[u8; 32],
        agent: &AgentId,
        group: &str,
        store: &str,
    ) -> Option<ShareGrant> {
        let state = self.read_state();
        state
            .received
            .get(grant_id)
            .or_else(|| state.issued.get(grant_id))
            .filter(|grant| self.gives_data_access(grant, agent, group, store))
            .cloned()
    }

    /// Every held grant that gives this install `Data` access to
    /// `(group, store)` on `agent`, in either role.
    pub(crate) fn data_grants_from(
        &self,
        agent: &AgentId,
        group: &str,
        store: &str,
    ) -> Vec<ShareGrant> {
        let state = self.read_state();
        state
            .received
            .values()
            .chain(state.issued.values())
            .filter(|grant| self.gives_data_access(grant, agent, group, store))
            .cloned()
            .collect()
    }

    fn gives_data_access(
        &self,
        grant: &ShareGrant,
        agent: &AgentId,
        group: &str,
        store: &str,
    ) -> bool {
        let grantee_is_us = match grant.grantee {
            Grantee::Agent(grantee) => grantee == self.local_agent,
            Grantee::User(user) => self.local_owner == Some(user),
        };
        grantee_is_us
            && grant.agents.contains(agent)
            && grant.caps.iter().any(|cap| {
                matches!(cap, ShareCap::Data { group: g, store: s, .. }
                    if g == group && s == store)
            })
    }

    /// Current relationship membership from already verified held grants.
    ///
    /// Only **issued** grants (signed by this install's owner) raise
    /// attribution/evidence standing; unaccepted foreign `received` grants
    /// remain inert and cannot self-promote a stranger out of the stranger
    /// attribution share.
    pub(crate) fn evidence_related(
        &self,
        agent: AgentId,
        cert: Option<&crate::identity::AgentCertificate>,
        revoked: &RevocationSet,
        now: u64,
    ) -> bool {
        self.evidence_related_in(&self.read_state(), agent, cert, revoked, now)
    }

    /// [`Self::evidence_related`] without ever blocking (x0x #1150 r7c,
    /// synchronous seams): `None` while a writer holds the store.
    pub(crate) fn try_evidence_related(
        &self,
        agent: AgentId,
        cert: Option<&crate::identity::AgentCertificate>,
        revoked: &RevocationSet,
        now: u64,
    ) -> Option<bool> {
        let state = match self.state.try_read() {
            Ok(state) => state,
            Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return None,
        };
        Some(self.evidence_related_in(&state, agent, cert, revoked, now))
    }

    fn evidence_related_in(
        &self,
        state: &StoreState,
        agent: AgentId,
        cert: Option<&crate::identity::AgentCertificate>,
        revoked: &RevocationSet,
        now: u64,
    ) -> bool {
        state.issued.values().any(|g| {
            g.is_active_at(now)
                && g.agents.contains(&self.local_agent)
                && !revoked.is_share_grant_revoked(&g.grant_id, &g.owner)
                && match g.grantee {
                    Grantee::Agent(a) => a == agent,
                    Grantee::User(u) => {
                        cert.is_some_and(|c| !c.is_expired(now) && c.user_id().ok() == Some(u))
                    }
                }
        })
    }

    /// A live issued grant edge, not merely two peers with unrelated grants.
    /// Received grants are excluded until explicit owner consent exists so an
    /// unsolicited foreign grant cannot widen evidence-lookup disclosure.
    pub(crate) fn evidence_context(
        &self,
        a: AgentId,
        a_cert: Option<&crate::identity::AgentCertificate>,
        b: AgentId,
        b_cert: Option<&crate::identity::AgentCertificate>,
        revoked: &RevocationSet,
        now: u64,
    ) -> bool {
        let matches =
            |grantee: &Grantee, agent, cert: Option<&crate::identity::AgentCertificate>| {
                match grantee {
                    Grantee::Agent(id) => *id == agent,
                    Grantee::User(id) => {
                        cert.is_some_and(|c| !c.is_expired(now) && c.user_id().ok() == Some(*id))
                    }
                }
            };
        let state = self.read_state();
        state.issued.values().any(|g| {
            g.is_active_at(now)
                && !revoked.is_share_grant_revoked(&g.grant_id, &g.owner)
                && ((g.agents.contains(&a) && matches(&g.grantee, b, b_cert))
                    || (g.agents.contains(&b) && matches(&g.grantee, a, a_cert)))
        })
    }

    /// The grant that the held grant `grant_id` renews, if it says so.
    #[must_use]
    pub fn supersedes(&self, grant_id: &[u8; 32]) -> Option<[u8; 32]> {
        self.supersedes_link(grant_id).map(|link| link.grant_id)
    }

    /// [`Self::supersedes`] with the owner's signature, for delivery.
    pub(crate) fn supersedes_link(&self, grant_id: &[u8; 32]) -> Option<SignedSupersedes> {
        self.lock_links().get(grant_id).cloned()
    }

    /// [`ShareGrant::to_view`], with `supersedes` (hex) on a renewal that
    /// carries the link.
    #[must_use]
    pub fn grant_view(
        &self,
        grant: &ShareGrant,
        now_unix: u64,
        revoked: bool,
    ) -> serde_json::Value {
        let mut view = grant.to_view(now_unix, revoked);
        if let Some(old) = self.supersedes(&grant.grant_id) {
            view["supersedes"] = serde_json::json!(hex::encode(old));
        }
        view
    }

    fn lock_links(&self) -> std::sync::MutexGuard<'_, BTreeMap<[u8; 32], SignedSupersedes>> {
        self.links
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Check a received link: the owner signed it for `grant`, and a named
    /// grant that is held here has the same issuer and grantee. A named grant
    /// that is not held (evicted, or never delivered) rests on the owner's
    /// signature.
    pub(crate) fn check_link(
        &self,
        grant: &ShareGrant,
        link: &SignedSupersedes,
    ) -> Result<(), ShareGrantError> {
        link.verify(grant)?;
        let state = self.read_state();
        match state.held(&link.grant_id) {
            Some(old) => supersedes::check_supersedes(grant, old),
            None => Ok(()),
        }
    }

    /// Keep the checked link of the held grant `grant_id`. The first link of
    /// a grant wins. A failed write is logged and not returned: the link is
    /// information, and it must not make a stored grant look refused.
    pub(crate) async fn record_link(&self, grant_id: [u8; 32], link: SignedSupersedes) {
        let _write = self.write_lock.lock().await;
        let rows: Vec<([u8; 32], SignedSupersedes)> = {
            let state = self.read_state();
            let mut links = self.lock_links();
            links.retain(|id, _| state.held(id).is_some());
            if state.held(&grant_id).is_none() || links.contains_key(&grant_id) {
                return;
            }
            links.insert(grant_id, link);
            links.iter().map(|(id, l)| (*id, l.clone())).collect()
        };
        if let Err(e) = self.persist_links(&rows).await {
            tracing::warn!("share-grant supersedes links not persisted: {e}");
        }
    }

    fn links_path(&self) -> Option<PathBuf> {
        self.path
            .as_ref()
            .map(|path| path.with_file_name(supersedes::SHARE_GRANT_LINKS_FILE))
    }

    async fn persist_links(&self, rows: &[([u8; 32], SignedSupersedes)]) -> Result<(), String> {
        let Some(path) = self.links_path() else {
            return Ok(());
        };
        let body = bincode::serialize(rows).map_err(|e| format!("encode: {e}"))?;
        let bytes = [supersedes::LINKS_MAGIC.as_slice(), &body].concat();
        crate::storage::write_private_bytes_durable_typed(&path, bytes)
            .await
            .map_err(|e| e.with_path(&path).to_string())
    }

    /// Load the links of the grants just loaded. An unreadable file loses
    /// only the links, so it is logged and does not block the store.
    async fn load_links(&self) {
        let Some(path) = self.links_path() else {
            return;
        };
        let bytes = match tokio::fs::read(&path).await {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(e) => {
                tracing::warn!("share-grant supersedes links not read: {e}");
                return;
            }
        };
        let rows = bytes
            .strip_prefix(supersedes::LINKS_MAGIC.as_slice())
            .and_then(|body| {
                strict_decode::<Vec<([u8; 32], SignedSupersedes)>>(body, body.len() as u64).ok()
            });
        let Some(rows) = rows else {
            tracing::warn!("share-grant supersedes links are malformed; loading grants without");
            return;
        };
        let state = self.read_state();
        *self.lock_links() = rows
            .into_iter()
            .filter(|(id, link)| {
                state
                    .held(id)
                    .is_some_and(|grant| link.verify(grant).is_ok())
            })
            .collect();
    }

    /// One issued grant by id.
    #[must_use]
    pub fn issued(&self, grant_id: &[u8; 32]) -> Option<ShareGrant> {
        self.read_state().issued.get(grant_id).cloned()
    }

    /// Issued grants that can open THIS daemon's agent at `now_unix`: signed
    /// by the local owner, listing the local agent, inside their window.
    /// Filters under the read lock and clones only the candidates.
    #[must_use]
    pub fn candidates_for_local_agent(&self, now_unix: u64) -> Vec<ShareGrant> {
        candidates_in(&self.state, self.local_owner, self.local_agent, now_unix)
    }

    /// #1239: [`Self::candidates_for_local_agent`] off the caller's Tokio
    /// worker. The state lock's synchronous read runs on a blocking worker;
    /// admission, the read and the result share `deadline`. A read still
    /// waiting at `deadline` fails closed (`Err(())`, so gates report Busy)
    /// and the next evaluation retries, while its worker stays queued behind
    /// the writer: once the lock frees it reads a snapshot, drops it and
    /// returns its permit. Admission is reserved before spawning, so readers
    /// stuck behind a store writer cannot grow the blocking pool without
    /// bound.
    pub(crate) async fn candidates_for_agent_before(
        &self,
        target_agent: AgentId,
        now_unix: u64,
        deadline: tokio::time::Instant,
    ) -> Result<Vec<ShareGrant>, ()> {
        if tokio::time::Instant::now() >= deadline {
            return Err(());
        }
        // Admission waits inside the same deadline: a writer held past the
        // budget pins every permit (a running read keeps its until the lock
        // frees), so an evaluation queued for admission must still fail
        // closed at the budget, not wait unbounded.
        let permit = tokio::time::timeout_at(deadline, Arc::clone(&self.reads).acquire_owned())
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?;
        if tokio::time::Instant::now() >= deadline {
            return Err(());
        }
        let state = Arc::clone(&self.state);
        let owner = self.local_owner;
        let (send, receive) = tokio::sync::oneshot::channel();
        let worker = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            if tokio::time::Instant::now() >= deadline {
                return;
            }
            let _ = send.send(candidates_in(&state, owner, target_agent, now_unix));
        });
        let read = tokio::time::timeout_at(deadline, receive).await;
        if read.is_err() {
            // Dropping a queued worker aborts it. A running synchronous read
            // cannot be aborted; it completes when the lock frees, drops the
            // snapshot and returns its permit.
            worker.abort();
        }
        let candidates = read.map_err(|_| ())?.map_err(|_| ())?;
        if tokio::time::Instant::now() >= deadline {
            return Err(());
        }
        Ok(candidates)
    }

    /// Bounded nonblocking snapshot of active received `ShareCap::Dm` grants
    /// naming this install's agent or owner as grantee and covering `target`
    /// (#1239 pattern).
    pub(crate) async fn received_dm_candidates_before(
        &self,
        target: AgentId,
        now_unix: u64,
        deadline: tokio::time::Instant,
    ) -> Result<Vec<ShareGrant>, ()> {
        if tokio::time::Instant::now() >= deadline {
            return Err(());
        }
        let permit = tokio::time::timeout_at(deadline, Arc::clone(&self.reads).acquire_owned())
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?;
        if tokio::time::Instant::now() >= deadline {
            return Err(());
        }
        let state = Arc::clone(&self.state);
        let owner = self.local_owner;
        let agent = self.local_agent;
        let (send, receive) = tokio::sync::oneshot::channel();
        let worker = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            if tokio::time::Instant::now() >= deadline {
                return;
            }
            let _ = send.send(received_dm_candidates_in(
                &state, owner, agent, target, now_unix,
            ));
        });
        let read = tokio::time::timeout_at(deadline, receive).await;
        if read.is_err() {
            worker.abort();
        }
        let candidates = read.map_err(|_| ())?.map_err(|_| ())?;
        if tokio::time::Instant::now() >= deadline {
            return Err(());
        }
        Ok(candidates)
    }

    /// Test seam (#1239): whether every bounded reader permit is free — no
    /// candidate read queued or running. Test builds only.
    #[cfg(test)]
    pub(crate) fn reads_idle_for_testing(&self) -> bool {
        self.reads
            .try_acquire_many(SHARE_GRANT_READ_PERMITS as u32)
            .is_ok()
    }

    /// Verify, classify and durably store a grant.
    ///
    /// Returns `Inserted` or `Duplicate` only once the grant is on disk (or
    /// the store is in-memory). Every refusal leaves the store unchanged,
    /// EXCEPT a post-rename durability failure (issue #1101): the grant is
    /// then already on disk, so it STAYS in memory and the store is
    /// poisoned ([`Self::poisoned_reason`]) — rolling memory back would
    /// leave a restart enforcing a grant whose ACK was withheld.
    ///
    /// # Errors
    /// Any [`ShareGrantError`]: invalid/forged ([`ShareGrant::verify`]),
    /// `Expired` at `now_unix`, `NotForUs`, `Conflict`, or `Store`. A
    /// `Store` error has one of two meanings. Usually the write failed
    /// before the rename, and the grant is rolled back. If
    /// [`Self::poisoned_reason`] is `Some`, the write crossed the rename
    /// but was not confirmed durable: the grant is kept, and the store
    /// refuses writes until a fresh [`Self::load`].
    pub async fn accept(
        &self,
        grant: ShareGrant,
        now_unix: u64,
    ) -> Result<DmTypedPayloadCompletion, ShareGrantError> {
        self.accept_reporting(grant, now_unix)
            .await
            .map_err(|refusal| refusal.error)
    }

    /// [`Self::accept`], and on refusal also whether this grant is held in
    /// memory (#1322 review P3), so the caller never describes a held
    /// grant as absent.
    pub(crate) async fn accept_reporting(
        &self,
        grant: ShareGrant,
        now_unix: u64,
    ) -> Result<DmTypedPayloadCompletion, WriteRefusal<ShareGrantError>> {
        self.accept_reporting_with_class(grant, now_unix, false)
            .await
    }

    pub(crate) async fn accept_reporting_with_class(
        &self,
        grant: ShareGrant,
        now_unix: u64,
        from_stranger: bool,
    ) -> Result<DmTypedPayloadCompletion, WriteRefusal<ShareGrantError>> {
        self.accept_reporting_with_revocations(grant, now_unix, from_stranger, None)
            .await
    }

    pub(crate) async fn accept_reporting_with_revocations(
        &self,
        grant: ShareGrant,
        now_unix: u64,
        from_stranger: bool,
        revocations: Option<&RwLock<RevocationSet>>,
    ) -> Result<DmTypedPayloadCompletion, WriteRefusal<ShareGrantError>> {
        grant.verify()?;
        grant.check_lifetime()?;
        grant.check_start(now_unix)?;
        if now_unix >= grant.expiry {
            return Err(ShareGrantError::Expired.into());
        }
        let role = self.classify(&grant).ok_or(ShareGrantError::NotForUs)?;
        if let Some(e) = &self.load_error {
            return Err(ShareGrantError::Store(format!(
                "store not writable (unreadable file): {e}"
            ))
            .into());
        }
        if let (GrantRole::Received, Some(set)) = (role, revocations) {
            if set
                .read()
                .await
                .is_share_grant_revoked(&grant.grant_id, &grant.owner)
            {
                return Err(revoked_grant());
            }
        }
        // Snapshot revoked received grant keys lazily only when a cap is
        // actually hit, and always outside `write_lock` / `state` to preserve
        // the `revocations` -> store lock order without holding a sync lock
        // across `.await`. Issued grants are never evicted on revocation so
        // retries keep `grant.expiry` instead of falling back to `u64::MAX`.
        let mut revoked_received: Option<HashSet<([u8; 32], UserId)>> = None;
        let (_write, evicted_received, evicted_issued, reclassify_gen_before) = loop {
            let write_guard = self.write_lock.lock().await;
            // Checked under `write_lock`: `poison` runs while a writer holds
            // it, so a writer that waited for the lock cannot slip past.
            if let Some(reason) = self.poisoned_reason() {
                let held = self
                    .read_state()
                    .role(role)
                    .get(&grant.grant_id)
                    .is_some_and(|stored| *stored == grant);
                return Err(WriteRefusal {
                    error: poisoned_by_earlier_write(&reason, held),
                    held,
                    refusal: None,
                });
            }
            let mut evicted_received: Vec<EvictedReceived> = Vec::new();
            let mut evicted_issued: Vec<ShareGrant> = Vec::new();
            let mut need_revoked_snapshot = false;
            let mut reclassify_gen_before = 0u64;
            {
                let mut state = self.write_state();
                if role == GrantRole::Received {
                    let held_state = &mut *state;
                    reclassify_gen_before = held_state.reclassify_gen;
                    if let Some(held) = held_state.received.get(&grant.grant_id) {
                        return if *held == grant {
                            if !from_stranger {
                                held_state.stranger_received_ids.remove(&grant.grant_id);
                            }
                            Ok(DmTypedPayloadCompletion::Duplicate)
                        } else {
                            Err(ShareGrantError::Conflict.into())
                        };
                    }
                    let owner_count = held_state
                        .received
                        .values()
                        .filter(|g| g.owner == grant.owner)
                        .count();
                    if from_stranger {
                        held_state
                            .stranger_received_ids
                            .retain(|id| held_state.received.contains_key(id));
                    }
                    let cap_hit = owner_count >= MAX_RECEIVED_GRANTS_PER_OWNER
                        || (from_stranger
                            && held_state.stranger_received_ids.len()
                                >= MAX_STRANGER_RECEIVED_GRANTS)
                        || held_state.received.len() >= MAX_STORED_GRANTS;
                    if cap_hit && revoked_received.is_none() && revocations.is_some() {
                        need_revoked_snapshot = true;
                    } else {
                        let is_evictable = |g: &ShareGrant| {
                            now_unix >= g.expiry
                                || revoked_received
                                    .as_ref()
                                    .is_some_and(|set| set.contains(&(g.grant_id, g.owner)))
                        };
                        if owner_count >= MAX_RECEIVED_GRANTS_PER_OWNER {
                            let to_evict: Vec<[u8; 32]> = held_state
                                .received
                                .values()
                                .filter(|g| g.owner == grant.owner && is_evictable(g))
                                .map(|g| g.grant_id)
                                .collect();
                            evict_received_rows(
                                held_state,
                                to_evict,
                                revoked_received.as_ref(),
                                &mut evicted_received,
                            );
                        }
                        let owner_count = held_state
                            .received
                            .values()
                            .filter(|g| g.owner == grant.owner)
                            .count();
                        if owner_count >= MAX_RECEIVED_GRANTS_PER_OWNER {
                            restore_received_rows(
                                held_state,
                                evicted_received,
                                reclassify_gen_before,
                            );
                            return Err(store_full("received grant cap per owner reached"));
                        }
                        if from_stranger {
                            if held_state.stranger_received_ids.len()
                                >= MAX_STRANGER_RECEIVED_GRANTS
                            {
                                let to_evict: Vec<[u8; 32]> = held_state
                                    .stranger_received_ids
                                    .iter()
                                    .copied()
                                    .filter(|id| {
                                        held_state.received.get(id).is_some_and(&is_evictable)
                                    })
                                    .collect();
                                evict_received_rows(
                                    held_state,
                                    to_evict,
                                    revoked_received.as_ref(),
                                    &mut evicted_received,
                                );
                            }
                            if held_state.stranger_received_ids.len()
                                >= MAX_STRANGER_RECEIVED_GRANTS
                            {
                                restore_received_rows(
                                    held_state,
                                    evicted_received,
                                    reclassify_gen_before,
                                );
                                return Err(store_full("stranger received grant cap reached"));
                            }
                        }
                        if held_state.received.len() >= MAX_STORED_GRANTS {
                            let to_evict: Vec<[u8; 32]> = held_state
                                .received
                                .values()
                                .filter(|g| is_evictable(g))
                                .map(|g| g.grant_id)
                                .collect();
                            evict_received_rows(
                                held_state,
                                to_evict,
                                revoked_received.as_ref(),
                                &mut evicted_received,
                            );
                        }
                        if held_state.received.len() >= MAX_STORED_GRANTS {
                            restore_received_rows(
                                held_state,
                                evicted_received,
                                reclassify_gen_before,
                            );
                            return Err(store_full("grant store is full"));
                        }
                        held_state.received.insert(grant.grant_id, grant.clone());
                        if from_stranger {
                            held_state.stranger_received_ids.insert(grant.grant_id);
                        }
                        for row in &evicted_received {
                            if row.was_revoked {
                                held_state.record_evicted_revoked_received((
                                    row.grant.grant_id,
                                    row.grant.owner,
                                ));
                            }
                        }
                    }
                } else {
                    let map = state.role_mut(role);
                    if let Some(held) = map.get(&grant.grant_id) {
                        return if *held == grant {
                            Ok(DmTypedPayloadCompletion::Duplicate)
                        } else {
                            Err(ShareGrantError::Conflict.into())
                        };
                    }
                    if map.len() >= MAX_STORED_GRANTS {
                        let expired_ids: Vec<[u8; 32]> = map
                            .values()
                            .filter(|g| now_unix >= g.expiry)
                            .map(|g| g.grant_id)
                            .collect();
                        for id in expired_ids {
                            if let Some(removed) = map.remove(&id) {
                                evicted_issued.push(removed);
                            }
                        }
                    }
                    if map.len() >= MAX_STORED_GRANTS {
                        for removed in evicted_issued {
                            map.insert(removed.grant_id, removed);
                        }
                        return Err(store_full("grant store is full"));
                    }
                    map.insert(grant.grant_id, grant.clone());
                }
            }
            if let (true, Some(set)) = (need_revoked_snapshot, revocations) {
                drop(write_guard);
                let snapshot = set.read().await.revoked_share_grant_keys();
                if snapshot.contains(&(grant.grant_id, grant.owner)) {
                    return Err(revoked_grant());
                }
                revoked_received = Some(snapshot);
                continue;
            }
            break (
                write_guard,
                evicted_received,
                evicted_issued,
                reclassify_gen_before,
            );
        };
        match self.persist().await {
            Ok(()) => {}
            Err(e) if e.crossed_rename() => {
                // Issue #1101: the rename already happened — the grant IS
                // in `share-grants.bin`. Keep it (memory matches the
                // advanced disk) and poison the store instead of rolling
                // memory back below an advanced disk; a restart must never
                // enforce a grant that was reported refused. Mirrors
                // `OwnerSyncStore` (review R5 finding 2).
                let reason = format!(
                    "applied, but durability is not confirmed (directory fsync failed): {e}; \
                     the change is in effect; restart x0xd to clear"
                );
                let error = poisoned_by_this_write(&reason);
                self.poison(reason);
                return Err(WriteRefusal {
                    error,
                    held: true,
                    refusal: None,
                });
            }
            Err(e) => {
                // Roll back: a grant that is not durable must not be
                // reported as stored (the durable ACK would be a lie), and any
                // evicted rows must be restored so memory matches disk.
                let mut state = self.write_state();
                state.role_mut(role).remove(&grant.grant_id);
                if role == GrantRole::Received {
                    state.stranger_received_ids.remove(&grant.grant_id);
                    restore_received_rows(&mut state, evicted_received, reclassify_gen_before);
                } else {
                    for removed in evicted_issued {
                        state.issued.insert(removed.grant_id, removed);
                    }
                }
                return Err(ShareGrantError::Store(format!("write {e}")).into());
            }
        }
        Ok(DmTypedPayloadCompletion::Inserted)
    }

    /// Poison the store: a durable write crossed the rename but could not
    /// be synced, so the durability contract is broken — the store refuses
    /// writes until a fresh `load` re-establishes ground truth (issue
    /// #1101; mirrors `OwnerSyncStore`, review R5 finding 2).
    fn poison(&self, reason: String) {
        *self
            .poisoned
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(reason);
    }

    /// Why the store is poisoned, if it is.
    #[must_use]
    pub fn poisoned_reason(&self) -> Option<String> {
        self.poisoned
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Write the store atomically (mode 0600). Callers hold `write_lock`.
    /// The error says which half of the durable write failed (issue
    /// #1101): `BeforeRename` leaves the old file in place (callers roll
    /// back), `AfterRename` means the new file is already there (callers
    /// keep the mutation and fail-stop).
    async fn persist(&self) -> Result<(), crate::storage::DurableWriteError> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let file = {
            let state = self.read_state();
            StoreFile {
                issued: state.issued.values().cloned().collect(),
                received: state.received.values().cloned().collect(),
            }
        };
        let body = bincode::serialize(&file).map_err(|e| {
            crate::storage::DurableWriteError::BeforeRename(std::io::Error::other(format!(
                "encode: {e}"
            )))
        })?;
        let mut bytes = Vec::with_capacity(STORE_MAGIC.len() + body.len());
        bytes.extend_from_slice(STORE_MAGIC);
        bytes.extend_from_slice(&body);
        // Durable (temp + fsync + rename + dir fsync): the completion that
        // follows releases a v2 ACK meaning "stored", which must survive
        // power loss.
        crate::storage::write_private_bytes_durable_typed(path, bytes)
            .await
            .map_err(|e| e.with_path(path))
    }
}

struct EvictedReceived {
    grant: ShareGrant,
    was_stranger: bool,
    was_revoked: bool,
}

fn evict_received_rows(
    state: &mut StoreState,
    ids: Vec<[u8; 32]>,
    revoked_received: Option<&HashSet<([u8; 32], UserId)>>,
    evicted: &mut Vec<EvictedReceived>,
) {
    for id in ids {
        let was_stranger = state.stranger_received_ids.remove(&id);
        if let Some(removed) = state.received.remove(&id) {
            let was_revoked = revoked_received
                .is_some_and(|set| set.contains(&(removed.grant_id, removed.owner)));
            evicted.push(EvictedReceived {
                grant: removed,
                was_stranger,
                was_revoked,
            });
        }
    }
}

fn restore_received_rows(
    state: &mut StoreState,
    evicted: Vec<EvictedReceived>,
    reclassify_gen_before: u64,
) {
    let reclassified = state.reclassify_gen != reclassify_gen_before;
    for row in evicted {
        let id = row.grant.grant_id;
        let owner = row.grant.owner;
        if row.was_revoked {
            state.take_evicted_revoked_received(&(id, owner));
        }
        let is_stranger = if reclassified {
            !state.last_trusted_owners.contains(&owner)
        } else {
            row.was_stranger
        };
        state.received.insert(id, row.grant);
        if is_stranger {
            state.stranger_received_ids.insert(id);
        } else {
            state.stranger_received_ids.remove(&id);
        }
    }
}

/// [`ShareGrantStore::candidates_for_local_agent`]'s filter, over a shared
/// state lock, so the bounded reader can run it on a blocking worker (#1239).
fn candidates_in(
    state: &std::sync::RwLock<StoreState>,
    owner: Option<UserId>,
    local_agent: AgentId,
    now_unix: u64,
) -> Vec<ShareGrant> {
    let Some(owner) = owner else {
        return Vec::new();
    };
    let state = state
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    state
        .issued
        .values()
        .filter(|g| g.owner == owner && g.agents.contains(&local_agent) && g.is_active_at(now_unix))
        .cloned()
        .collect()
}

/// [`ShareGrantStore::received_dm_candidates_before`]'s filter over
/// `state.received` for grants covering `target`.
fn received_dm_candidates_in(
    state: &std::sync::RwLock<StoreState>,
    local_owner: Option<UserId>,
    local_agent: AgentId,
    target: AgentId,
    now_unix: u64,
) -> Vec<ShareGrant> {
    let state = state
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    state
        .received
        .values()
        .filter(|g| {
            let grantee_is_us = match g.grantee {
                Grantee::Agent(agent) => agent == local_agent,
                Grantee::User(user) => local_owner == Some(user),
            };
            grantee_is_us
                && g.is_active_at(now_unix)
                && g.caps.contains(&ShareCap::Dm)
                && g.agents.contains(&target)
        })
        .cloned()
        .collect()
}

/// Bincode decode matching `bincode::serialize`'s encoding (fixint, little
/// endian) but STRICT: trailing bytes are an error and reads are bounded by
/// `limit` (which also bounds preallocation).
fn strict_decode<T: serde::de::DeserializeOwned>(
    bytes: &[u8],
    limit: u64,
) -> Result<T, Box<bincode::ErrorKind>> {
    use bincode::Options;
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(limit)
        .reject_trailing_bytes()
        .deserialize(bytes)
}

fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// What the grants held here confer on one requester pair, for this
/// daemon's own agent (ADR-0070 §2). The union over every matching grant.
///
/// Public fields only — Connect grant ids used for ADR-0074 live-stream
/// labels live on the crate-private `GrantAccessEval` wrapper so
/// downstream `GrantAccess { ..Default::default() }` literals keep compiling.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GrantAccess {
    /// `Dm`: DMs are accepted (`Unknown`/`AcceptWithFlag` → `Accept`).
    pub dm: bool,
    /// `Exec`: `principal = "grant"` exec entries may match.
    pub exec: bool,
    /// `Connect`: `principal = "grant"` connect entries may match for these
    /// target ports.
    pub connect_ports: BTreeSet<u16>,
    /// `GroupInvite`: groups may be seeded without a contact entry.
    pub group_invite: bool,
    /// `Call` (ADR-0073): the inbound call gate admits the caller (#980).
    pub call: bool,
    /// `Data` (#1094): per `(group, store)` access conferred by the grants.
    /// `Rw` wins where grants overlap.
    pub data: BTreeMap<(String, String), DataAccess>,
}

/// Crate-private evaluation result: public access bits plus the Connect
/// grant ids that cover a live forward (ADR-0074 §4 authority label).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct GrantAccessEval {
    pub access: GrantAccess,
    pub connect_grant_ids: BTreeSet<[u8; 32]>,
    pub dm_grant_ids: BTreeSet<[u8; 32]>,
    pub data_grant_ids: BTreeMap<(String, String), BTreeSet<[u8; 32]>>,
}

impl std::ops::Deref for GrantAccessEval {
    type Target = GrantAccess;
    fn deref(&self) -> &GrantAccess {
        &self.access
    }
}

impl GrantAccess {
    /// Whether no capability is conferred.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Whether a `Connect` capability covers `port`.
    #[must_use]
    pub fn allows_connect_port(&self, port: u16) -> bool {
        self.connect_ports.contains(&port)
    }

    /// Whether a `Data` capability covers reading `store` in `group`.
    #[must_use]
    pub fn allows_data_read(&self, group: &str, store: &str) -> bool {
        self.data
            .contains_key(&(group.to_string(), store.to_string()))
    }

    /// Whether a `Data` capability covers writing `store` in `group`.
    #[must_use]
    pub fn allows_data_write(&self, group: &str, store: &str) -> bool {
        self.data.get(&(group.to_string(), store.to_string())) == Some(&DataAccess::Rw)
    }

    fn absorb(&mut self, caps: &BTreeSet<ShareCap>) {
        for cap in caps {
            match cap {
                ShareCap::Dm => self.dm = true,
                ShareCap::Exec => self.exec = true,
                ShareCap::Connect { ports } => self.connect_ports.extend(ports.iter().copied()),
                ShareCap::GroupInvite => self.group_invite = true,
                ShareCap::Call => self.call = true,
                ShareCap::Data {
                    group,
                    store,
                    access,
                } => {
                    let entry = self
                        .data
                        .entry((group.clone(), store.clone()))
                        .or_insert(*access);
                    *entry = (*entry).max(*access);
                }
            }
        }
    }
}

impl GrantAccessEval {
    fn absorb(&mut self, caps: &BTreeSet<ShareCap>, grant_id: [u8; 32]) {
        let conferred_connect = caps
            .iter()
            .any(|cap| matches!(cap, ShareCap::Connect { .. }));
        let conferred_dm = caps.contains(&ShareCap::Dm);
        for cap in caps {
            if let ShareCap::Data { group, store, .. } = cap {
                self.data_grant_ids
                    .entry((group.clone(), store.clone()))
                    .or_default()
                    .insert(grant_id);
            }
        }
        self.access.absorb(caps);
        if conferred_connect {
            self.connect_grant_ids.insert(grant_id);
        }
        if conferred_dm {
            self.dm_grant_ids.insert(grant_id);
        }
    }
}

/// Evaluate the grants held in `store` for `(requester_agent,
/// requester_machine)` at `now_unix`. Every failure is "no grant":
///
/// 1. a grant counts only when signed by this install's owner, listing this
///    daemon's agent, and inside `[not_before, expiry)`;
/// 2. the requester's machine must equal its AUTHENTICATED binding (#890;
///    the slice-1 hardened rule) — a claimed or rewritten discovery-cache
///    machine never pairs, so a spoofed raw Direct claim (#898) gains
///    nothing;
/// 3. the requester agent, machine and ADR-0043 binding must not be revoked,
///    and the grant itself must not be revoked (`x0x.revocation.v3`);
/// 4. `Grantee::Agent(a)` matches exactly `a`; `Grantee::User(u)` matches a
///    requester whose cached `AgentCertificate` is valid, unexpired, binds
///    exactly this agent and is signed by `u`.
///
/// Callers apply explicit local denials (`Blocked`, machine-pin mismatch)
/// first — see [`OwnerTrust::grant_access`].
pub async fn evaluate_grant_access(
    store: &ShareGrantStore,
    bindings: &AuthenticatedMachineBindings,
    discovery_cache: &RwLock<HashMap<AgentId, DiscoveredAgent>>,
    revocation_set: &RwLock<RevocationSet>,
    requester_agent: &AgentId,
    requester_machine: &MachineId,
    now_unix: u64,
) -> GrantAccess {
    evaluate_grant_access_with_evidence(
        store,
        bindings,
        discovery_cache,
        revocation_set,
        requester_agent,
        requester_machine,
        now_unix,
        None,
        true,
    )
    .await
    // Contention past the read budget fails closed to empty access
    // (`Err(())` collapses here); the next evaluation retries.
    .unwrap_or_default()
    .access
}

/// #1239: one budget for this evaluation's synchronous authority reads —
/// the grant-store candidates snapshot, the Lookup and the local usable
/// views. Five seconds matches the load barrier and the ADR-0074 reauth
/// bound; it is an internal budget, not a wire, storage or API constant. A
/// read still waiting at the deadline fails closed (`Err(())`, so gates
/// report Busy) and the next evaluation retries.
pub(crate) const EVIDENCE_READ_BUDGET: std::time::Duration = std::time::Duration::from_secs(5);

/// With `allow_network_lookup = false`, skip EvidenceV1 wait/lookup but still
/// read local usable evidence (`try_usable`) so a reauth pass keeps
/// authenticated bindings without network I/O.
///
/// Returns `Err(())` when a bounded synchronous authority read (the grant
/// store's candidates snapshot, or an evidence read) is still contended at
/// the budget — callers that need Busy (gates / reauth) must not collapse
/// this to empty access.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn evaluate_grant_access_with_evidence(
    store: &ShareGrantStore,
    bindings: &AuthenticatedMachineBindings,
    discovery_cache: &RwLock<HashMap<AgentId, DiscoveredAgent>>,
    revocation_set: &RwLock<RevocationSet>,
    requester_agent: &AgentId,
    requester_machine: &MachineId,
    now_unix: u64,
    evidence: Option<&std::sync::Arc<crate::peer_evidence::EvidenceRuntime>>,
    allow_network_lookup: bool,
) -> Result<GrantAccessEval, ()> {
    evaluate_grant_access_for_agent_with_evidence(
        store,
        bindings,
        discovery_cache,
        revocation_set,
        requester_agent,
        None,
        store.local_agent(),
        requester_machine,
        now_unix,
        evidence,
        allow_network_lookup,
    )
    .await
}

/// Evaluate grants held in `store` for a specific `target_agent` (either the
/// daemon's own `AgentId` or an enrolled local harness's `sub_agent_id`).
///
/// Only issued grants signed by `local_owner` whose `grant.agents` explicitly
/// contains `target_agent` can match; a grant listing only the daemon's
/// `AgentId` never fans out to a sub-agent harness.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn evaluate_grant_access_for_agent_with_evidence(
    store: &ShareGrantStore,
    bindings: &AuthenticatedMachineBindings,
    discovery_cache: &RwLock<HashMap<AgentId, DiscoveredAgent>>,
    revocation_set: &RwLock<RevocationSet>,
    requester_agent: &AgentId,
    requester_sub_agent: Option<&AgentId>,
    target_agent: AgentId,
    requester_machine: &MachineId,
    now_unix: u64,
    evidence: Option<&std::sync::Arc<crate::peer_evidence::EvidenceRuntime>>,
    allow_network_lookup: bool,
) -> Result<GrantAccessEval, ()> {
    let evaluated_at = std::time::Instant::now();
    let mut access = GrantAccessEval::default();
    // A failed clock read maps to 0; never evaluate validity windows
    // against it (it could reactivate a long-expired grant). Fail closed.
    if now_unix == 0 {
        return Ok(access);
    }
    // #1239: the candidates snapshot, the Lookup and the usable views below
    // run their synchronous store reads on bounded blocking workers under
    // one budget, so a held store can no longer stall this evaluation's
    // Tokio worker. Sources are re-read after the Lookup exactly as before.
    let deadline = tokio::time::Instant::now() + EVIDENCE_READ_BUDGET;
    let candidates = store
        .candidates_for_agent_before(target_agent, now_unix, deadline)
        .await?;
    if candidates.is_empty() {
        return Ok(access);
    }
    if allow_network_lookup
        && crate::dm_inbox::authenticated_machine_binding(bindings, requester_agent)
            .await
            .is_none()
    {
        if let Some(evidence) = evidence {
            if evidence.wait(0).await {
                let _ = evidence
                    .lookup_before(*requester_agent, Some(*requester_machine), deadline)
                    .await;
            }
        }
    }
    let now_unix = now_unix.saturating_add(evaluated_at.elapsed().as_secs());
    let now_ms = now_unix.saturating_mul(1000);
    // Local usable view: `Err(())` is lock contention on the nonblocking
    // path, or contention past the budget on the bounded path.
    async fn usable_view(
        runtime: &std::sync::Arc<crate::peer_evidence::EvidenceRuntime>,
        requester_agent: &AgentId,
        requester_machine: &MachineId,
        now_ms: u64,
        allow_network_lookup: bool,
        deadline: tokio::time::Instant,
    ) -> Result<Option<std::sync::Arc<crate::peer_evidence::EvidenceView>>, ()> {
        if allow_network_lookup {
            runtime
                .usable_before(*requester_agent, Some(*requester_machine), deadline)
                .await
        } else {
            runtime.try_usable(*requester_agent, *requester_machine, now_ms)
        }
    }
    match crate::dm_inbox::authenticated_machine_binding(bindings, requester_agent).await {
        Some(bound) if bound == *requester_machine => {}
        None => {
            let view = match evidence {
                Some(runtime) => {
                    usable_view(
                        runtime,
                        requester_agent,
                        requester_machine,
                        now_ms,
                        allow_network_lookup,
                        deadline,
                    )
                    .await?
                }
                None => None,
            };
            if view.is_none() {
                return Ok(access);
            }
        }
        _ => return Ok(access),
    }
    let live: Vec<ShareGrant> = {
        let revoked = revocation_set.read().await;
        if revoked.revocation_resync_required()
            || revoked.is_agent_revoked(&target_agent)
            || revoked.is_agent_revoked(requester_agent)
            || revoked.is_machine_revoked(requester_machine)
            || revoked.is_binding_revoked(requester_agent, requester_machine)
            || requester_sub_agent.is_some_and(|sub| {
                revoked.is_agent_revoked(sub) || revoked.is_binding_revoked(sub, requester_machine)
            })
        {
            return Ok(access);
        }
        candidates
            .into_iter()
            .filter(|g| {
                g.is_active_at(now_unix) && !revoked.is_share_grant_revoked(&g.grant_id, &g.owner)
            })
            .collect()
    };
    let cert = if live.iter().any(|g| matches!(g.grantee, Grantee::User(_))) {
        let from_discovery = discovery_cache
            .read()
            .await
            .get(requester_agent)
            .and_then(|entry| entry.agent_certificate.clone());
        match from_discovery {
            Some(cert) => Some(cert),
            None => match evidence {
                Some(runtime) => usable_view(
                    runtime,
                    requester_agent,
                    requester_machine,
                    now_ms,
                    allow_network_lookup,
                    deadline,
                )
                .await?
                .and_then(|v| v.certificate.clone()),
                None => None,
            },
        }
    } else {
        None
    };
    for grant in &live {
        let grantee_matches = match grant.grantee {
            Grantee::Agent(agent) => {
                agent == *requester_agent || requester_sub_agent == Some(&agent)
            }
            Grantee::User(user) => cert.as_ref().is_some_and(|cert| {
                crate::owner_trust::certificate_chains_to_owner(
                    &user,
                    requester_agent,
                    cert,
                    false,
                    now_unix,
                )
            }),
        };
        if grantee_matches {
            access.absorb(&grant.caps, grant.grant_id);
        }
    }
    Ok(access)
}

/// The DM-acceptance input of ADR-0070 §2, handed to the DM inbox: a
/// grantee holding a current `Dm` grant for this daemon's agent is promoted
/// from `Unknown`/`AcceptWithFlag` to `Accept`.
#[derive(Clone)]
pub struct ShareGrantDmGate {
    owner_trust: OwnerTrust,
    discovery_cache: Arc<RwLock<HashMap<AgentId, DiscoveredAgent>>>,
}

impl std::fmt::Debug for ShareGrantDmGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShareGrantDmGate").finish_non_exhaustive()
    }
}

impl ShareGrantDmGate {
    /// Gate over the agent's owner-trust source (which holds the grant
    /// store and authenticated bindings) and its discovery cache.
    #[must_use]
    pub fn new(
        owner_trust: OwnerTrust,
        discovery_cache: Arc<RwLock<HashMap<AgentId, DiscoveredAgent>>>,
    ) -> Self {
        Self {
            owner_trust,
            discovery_cache,
        }
    }

    /// Whether a current `Dm` grant covers `(sender, sender_machine)`.
    pub async fn dm_allowed(
        &self,
        contacts: &RwLock<ContactStore>,
        revocation_set: &RwLock<RevocationSet>,
        sender: &AgentId,
        sender_machine: &MachineId,
    ) -> bool {
        self.owner_trust
            .grant_access(
                contacts,
                &self.discovery_cache,
                revocation_set,
                sender,
                sender_machine,
            )
            .await
            .dm
    }
}

/// Handle one typed share-grant DM (the durable route's handler).
///
/// Resolves the completion with `Inserted`/`Duplicate` only once the grant
/// is verified and stored. A final refusal of a grant from an accepted
/// sender resolves `Refused` (see [`refusal`]); every other failure resolves
/// `Err`, which withholds the v2 ACK. Returns the outcome for logging and
/// tests.
pub async fn handle_share_grant_dm(
    store: Option<&ShareGrantStore>,
    typed: DmTypedPayload,
) -> DmTypedPayloadCompletionResult {
    handle_share_grant_dm_checked(store, None, typed).await
}

/// [`handle_share_grant_dm`] that also refuses (nothing stored) a grant
/// already revoked in `revocations` — defence in depth for #983 post-merge
/// P1: a delivery that races its own revocation is never
/// stored by a daemon that already knows the revocation. The daemon routes
/// deliveries here.
pub async fn handle_share_grant_dm_checked(
    store: Option<&ShareGrantStore>,
    revocations: Option<&RwLock<RevocationSet>>,
    typed: DmTypedPayload,
) -> DmTypedPayloadCompletionResult {
    let DmTypedPayload {
        sender,
        payload,
        trust_decision,
        completion,
        ..
    } = typed;
    // #1322 review P3: a refused grant can still be held (a post-rename
    // failure, or a sender retry of that grant). Track it, so the log
    // never says "not stored" for a held grant. The ACK is withheld
    // either way.
    let mut held = false;
    let is_stranger = matches!(
        trust_decision,
        Some(crate::trust::TrustDecision::Unknown | crate::trust::TrustDecision::AcceptWithFlag)
    );
    let result = match store {
        None => Err("share grants are not enabled on this daemon"
            .to_string()
            .into()),
        Some(store) if is_stranger && !store.admit_stranger_dm_grant(sender) => {
            Err("share grant rate limit exceeded".to_string().into())
        }
        Some(store) => match ShareGrant::from_dm_payload(&payload) {
            Ok(grant) => {
                let revoked = match revocations {
                    Some(set) => set
                        .read()
                        .await
                        .is_share_grant_revoked(&grant.grant_id, &grant.owner),
                    None => false,
                };
                let start_reached = grant.check_start(unix_now_secs()).is_ok();
                if revoked {
                    Err(GrantReceiveError::refused(
                        GrantRefusal::Revoked,
                        "share grant is revoked; not stored",
                    ))
                } else {
                    store
                        .accept_reporting_with_revocations(
                            grant,
                            unix_now_secs(),
                            is_stranger,
                            revocations,
                        )
                        .await
                        .map_err(|refusal| {
                            held = refusal.held;
                            refusal.into_receive_error(start_reached)
                        })
                }
            }
            // Not a final refusal: a newer sender may use a capability this
            // version cannot decode, and this install can still upgrade.
            Err(e) => Err(e.to_string().into()),
        },
    };
    let result = refusal::receive_completion(result, trust_decision);
    match &result {
        Ok(DmTypedPayloadCompletion::Refused(code)) => tracing::info!(
            sender = %hex::encode(sender.as_bytes()),
            code,
            "share grant refused for good; not stored, refusal ACK requested"
        ),
        Ok(outcome) => tracing::info!(
            sender = %hex::encode(sender.as_bytes()),
            ?outcome,
            "share grant received and stored"
        ),
        Err(reason) if held => tracing::warn!(
            sender = %hex::encode(sender.as_bytes()),
            reason = %reason,
            "share grant held in memory and in the file, but the grant store is not confirmed \
             durable; ACK withheld"
        ),
        Err(reason) => tracing::info!(
            sender = %hex::encode(sender.as_bytes()),
            reason = %reason,
            "share grant refused; not stored, ACK withheld"
        ),
    }
    if let Some(completion) = completion {
        let _ = completion.send(result.clone());
    }
    result
}

/// Send-layer retries for one grant delivery. Every retry reuses the same
/// logical request id, so a receiver that already stored the grant answers
/// `Duplicate` and the retry is idempotent.
pub const GRANT_DELIVERY_RETRIES: u8 = 3;

/// One grant-delivery recipient, classified for ADR 0079: `grantee_side`
/// recipients may get the names-carrying v2 envelope; shared-agent daemons
/// (which enforce the grant) and extra recipients always get v1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrantRecipient {
    /// The recipient agent.
    pub agent: AgentId,
    /// Whether this recipient receives the grant AS the grantee.
    pub grantee_side: bool,
}

/// Outcome of delivering a grant to one recipient agent.
#[derive(Debug, Clone, Serialize)]
pub struct GrantDelivery {
    /// Recipient agent (hex).
    pub agent: String,
    /// `true` once the recipient's durable v2 ACK arrived.
    pub delivered: bool,
    /// `true` when delivery failed and the grant was durably queued in the
    /// owner-side redelivery outbox (#926), which keeps retrying it.
    pub queued: bool,
    /// Why delivery failed, if it did (and why it was not durably queued,
    /// if it was not: either it is not queued, or it is queued but its
    /// outbox write is not confirmed durable).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Why the recipient refused the grant for good. Then `delivered` and
    /// `queued` are both `false`, and nothing retries this delivery.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refused: Option<GrantRefusal>,
    /// The envelope sent (or queued) for this recipient: `"v1"` (the plain
    /// ADR-0070 grant), `"v2"` (the ADR 0079 names-carrying envelope) or
    /// `"v3"` (a renewal with its `supersedes` link).
    pub envelope: &'static str,
}

/// What one recipient is sent: the optional sections around the unchanged
/// v1 grant.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct GrantSections {
    pub(crate) names: Option<names::SignedGrantNames>,
    pub(crate) supersedes: Option<SignedSupersedes>,
}

impl GrantSections {
    fn envelope(&self) -> &'static str {
        match (&self.supersedes, &self.names) {
            (Some(_), _) => "v3",
            (None, Some(_)) => "v2",
            (None, None) => "v1",
        }
    }

    /// The DM payload and its logical request id. The same grant and
    /// sections always give the same bytes, so every retry is the same
    /// idempotent logical request.
    fn request(&self, grant: &ShareGrant) -> Result<(Vec<u8>, [u8; 16]), ShareGrantError> {
        match (&self.supersedes, &self.names) {
            (Some(link), names) => {
                let envelope = supersedes::ShareGrantV3 {
                    grant: grant.clone(),
                    names: names.clone(),
                    supersedes: link.clone(),
                };
                Ok(with_request_id(envelope.to_dm_payload()?))
            }
            (None, Some(names)) => names::grant_delivery_request_v2(
                &names::ShareGrantV2::from_parts(grant.clone(), names.clone()),
            ),
            (None, None) => grant_delivery_request(grant),
        }
    }
}

/// How long the other sends of a grant may still finish once one recipient
/// has refused it. Then they go to the redelivery outbox, so the caller
/// learns of the refusal without waiting for an offline recipient.
pub const GRANT_REFUSAL_GRACE: std::time::Duration = std::time::Duration::from_secs(2);

/// The exact typed-DM payload and logical request id a grant is delivered
/// with. The request id is derived from the payload, so the first delivery
/// and every outbox retry (#926) are the SAME logical request: a receiver
/// that already stored the grant answers `Duplicate`.
///
/// # Errors
/// The grant cannot be encoded ([`ShareGrant::to_dm_payload`]).
pub fn grant_delivery_request(grant: &ShareGrant) -> Result<(Vec<u8>, [u8; 16]), ShareGrantError> {
    Ok(with_request_id(grant.to_dm_payload()?))
}

/// `payload` with its logical request id, which is derived from the bytes so
/// that every retry is the same logical request.
fn with_request_id(payload: Vec<u8>) -> (Vec<u8>, [u8; 16]) {
    let mut request_id = [0u8; 16];
    request_id.copy_from_slice(&blake3::hash(&payload).as_bytes()[..16]);
    (payload, request_id)
}

/// Deliver `grant` to each recipient concurrently through `send` (which
/// must return `Ok` only on the recipient's durable v2 ACK) and durably
/// queue every failed recipient in `outbox` for redelivery (#926).
///
/// The sends run while holding the outbox send gate shared
/// ([`outbox::GrantRedeliveryOutbox::send_permit`], #994 r1) after checking
/// the grant is not already revoked, each bounded by
/// [`outbox::GRANT_SEND_DEADLINE`]: a `DELETE /grants/:id` racing this POST
/// waits until these sends have returned (or timed out), and none is started
/// after it. A DM already on the wire may still land; the receiver then drops
/// it when the revocation arrives (see the contract in [`outbox`]). The
/// permit is released before queueing.
///
/// A failed recipient is queued with the clock read at QUEUE time (`now`),
/// not before the send, and only if the grant is not revoked by then (see
/// [`outbox::GrantRedeliveryOutbox::enqueue`]; #983 post-merge P1).
pub async fn deliver_grant_via<F, Fut, E>(
    grant: &ShareGrant,
    recipients: &[AgentId],
    outbox: Option<&outbox::GrantRedeliveryOutbox>,
    revocations: &RwLock<RevocationSet>,
    now: impl Fn() -> u64,
    send: F,
) -> Vec<GrantDelivery>
where
    F: Fn(AgentId, Vec<u8>, [u8; 16]) -> Fut,
    Fut: std::future::Future<Output = Result<(), E>>,
    E: Into<GrantSendError>,
{
    let classified: Vec<(AgentId, bool)> = recipients.iter().map(|a| (*a, false)).collect();
    deliver_grant_via_classified(grant, None, &classified, outbox, revocations, now, send).await
}

/// ADR 0079 §1 "Who gets v2": `(recipient, use_v2)` for each recipient. A
/// recipient gets the names-carrying v2 envelope only when an envelope
/// exists, the recipient is grantee-side (never a shared-agent daemon), and
/// `names_bit` reports a current verified advert that sets bit 14
/// (`Some(true)`). No advert (`None`) or an advert without the bit
/// (`Some(false)`) gets v1, so old peers never see the new prefix.
pub fn choose_grant_envelopes(
    recipients: &[GrantRecipient],
    has_envelope: bool,
    names_bit: impl Fn(&AgentId) -> Option<bool>,
) -> Vec<(AgentId, bool)> {
    recipients
        .iter()
        .map(|r| {
            let use_v2 = has_envelope && r.grantee_side && names_bit(&r.agent) == Some(true);
            (r.agent, use_v2)
        })
        .collect()
}

/// [`deliver_grant_via`] with the ADR 0079 per-recipient envelope choice:
/// a recipient flagged `true` is sent the v2 names-carrying payload built
/// from `envelope` (which must be present and must wrap this `grant`);
/// every other recipient gets the plain v1 payload. A failed v2 recipient
/// is queued WITH its names attachment, so the outbox retry resends the
/// same bytes.
pub async fn deliver_grant_via_classified<F, Fut, E>(
    grant: &ShareGrant,
    envelope: Option<&names::ShareGrantV2>,
    recipients: &[(AgentId, bool)],
    outbox: Option<&outbox::GrantRedeliveryOutbox>,
    revocations: &RwLock<RevocationSet>,
    now: impl Fn() -> u64,
    send: F,
) -> Vec<GrantDelivery>
where
    F: Fn(AgentId, Vec<u8>, [u8; 16]) -> Fut,
    Fut: std::future::Future<Output = Result<(), E>>,
    E: Into<GrantSendError>,
{
    let attachment = envelope.map(names::ShareGrantV2::attachment);
    let unbuildable = |use_v2: bool| use_v2 && attachment.is_none();
    let plan = recipients
        .iter()
        .filter(|(_, use_v2)| !unbuildable(*use_v2))
        .map(|(recipient, use_v2)| {
            let sections = GrantSections {
                names: attachment.clone().filter(|_| *use_v2),
                supersedes: None,
            };
            (*recipient, sections)
        })
        .collect();
    let mut out = deliver_grant_sections(grant, plan, outbox, revocations, now, send).await;
    for (index, (recipient, use_v2)) in recipients.iter().enumerate() {
        if unbuildable(*use_v2) {
            let row = GrantDelivery {
                agent: hex::encode(recipient.as_bytes()),
                delivered: false,
                queued: false,
                error: Some("v2 recipient without a names envelope".to_string()),
                refused: None,
                envelope: "v2",
            };
            out.insert(index, row);
        }
    }
    out
}

/// The delivery behind [`deliver_grant_via`]: send each recipient the grant
/// with its sections, queue what failed, and never queue what a recipient
/// refused. With an outbox, a refusal ends the wait for the other sends after
/// [`GRANT_REFUSAL_GRACE`]; a send cut off then is queued, as one cut off by
/// [`outbox::GRANT_SEND_DEADLINE`] is.
async fn deliver_grant_sections<F, Fut, E>(
    grant: &ShareGrant,
    plan: Vec<(AgentId, GrantSections)>,
    outbox: Option<&outbox::GrantRedeliveryOutbox>,
    revocations: &RwLock<RevocationSet>,
    now: impl Fn() -> u64,
    send: F,
) -> Vec<GrantDelivery>
where
    F: Fn(AgentId, Vec<u8>, [u8; 16]) -> Fut,
    Fut: std::future::Future<Output = Result<(), E>>,
    E: Into<GrantSendError>,
{
    use futures::StreamExt;

    let mut out: Vec<GrantDelivery> = plan
        .iter()
        .map(|(recipient, sections)| GrantDelivery {
            agent: hex::encode(recipient.as_bytes()),
            delivered: false,
            queued: false,
            error: None,
            refused: None,
            envelope: sections.envelope(),
        })
        .collect();
    let permit = match outbox {
        Some(outbox) => Some(outbox.send_permit().await),
        None => None,
    };
    if revocations
        .read()
        .await
        .is_share_grant_revoked(&grant.grant_id, &grant.owner)
    {
        for row in &mut out {
            row.error = Some("grant is revoked; not delivered".to_string());
        }
        return out;
    }
    let mut unsettled: BTreeSet<usize> = BTreeSet::new();
    let mut sends = futures::stream::FuturesUnordered::new();
    for (index, (recipient, sections)) in plan.iter().enumerate() {
        match sections.request(grant) {
            Ok((payload, request_id)) => {
                unsettled.insert(index);
                let sent = outbox::bounded_send(send(*recipient, payload, request_id));
                sends.push(async move { (index, sent.await) });
            }
            // Never sent, and a queued retry could not build it either.
            Err(e) => out[index].error = Some(e.to_string()),
        }
    }
    let mut give_up_at = None;
    loop {
        let next = match give_up_at {
            Some(at) => tokio::time::timeout_at(at, sends.next())
                .await
                .ok()
                .flatten(),
            None => sends.next().await,
        };
        let Some((index, outcome)) = next else {
            break;
        };
        match outcome {
            Ok(()) => {
                unsettled.remove(&index);
                out[index].delivered = true;
            }
            Err(error) => {
                out[index].error = Some(error.to_string());
                if let GrantSendError::Refused(refusal) = error {
                    unsettled.remove(&index);
                    out[index].refused = Some(refusal);
                    if outbox.is_some() && give_up_at.is_none() {
                        give_up_at = Some(tokio::time::Instant::now() + GRANT_REFUSAL_GRACE);
                    }
                }
            }
        }
    }
    drop(sends);
    // Release before queueing: `enqueue` takes the gate again, and a
    // revocation queued for it in between must be allowed to run first.
    drop(permit);
    for index in unsettled {
        let (recipient, sections) = &plan[index];
        out[index].error.get_or_insert_with(|| {
            "no answer yet; another recipient refused the grant".to_string()
        });
        out[index].queued = queue_failed_delivery(
            grant,
            sections,
            *recipient,
            outbox,
            revocations,
            now(),
            &mut out[index].error,
        )
        .await;
    }
    out
}

/// Queue one failed delivery; returns whether it is now queued. A refusal
/// is appended to `error` so the owner sees why it will not be retried.
async fn queue_failed_delivery(
    grant: &ShareGrant,
    sections: &GrantSections,
    recipient: AgentId,
    outbox: Option<&outbox::GrantRedeliveryOutbox>,
    revocations: &RwLock<RevocationSet>,
    now_unix: u64,
    error: &mut Option<String>,
) -> bool {
    let Some(outbox) = outbox else {
        return false;
    };
    match outbox
        .enqueue_reporting(grant, sections, recipient, now_unix, revocations)
        .await
    {
        Ok(_) => true,
        Err(refusal) => {
            // #1322 review P3: a held entry stays queued (the worker
            // retries it), but it is not confirmed durable, so it is not
            // reported as `queued`. The error must not call it absent.
            let e = refusal.error;
            let reason = if refusal.held {
                format!("queued for redelivery, but not confirmed durable: {e}")
            } else {
                format!("not queued for redelivery: {e}")
            };
            *error = Some(match error.take() {
                Some(prev) => format!("{prev}; {reason}"),
                None => reason,
            });
            false
        }
    }
}

impl crate::Agent {
    /// Install the grant store (the daemon does this once at startup).
    pub fn install_share_grant_store(&self, store: Arc<ShareGrantStore>) {
        self.owner_trust().install_share_grant_store(store);
    }

    /// The installed grant store, if any.
    #[must_use]
    pub fn share_grant_store(&self) -> Option<Arc<ShareGrantStore>> {
        self.owner_trust().share_grant_store()
    }

    /// Handle one delivered share grant (the daemon's typed-DM route):
    /// [`handle_share_grant_dm_checked`] against this daemon's store and
    /// revocation set.
    pub async fn handle_share_grant_delivery(
        &self,
        typed: DmTypedPayload,
    ) -> DmTypedPayloadCompletionResult {
        let store = self.share_grant_store();
        handle_share_grant_dm_checked(store.as_deref(), Some(&self.revocation_set), typed).await
    }

    /// What the held grants confer on `(agent_id, machine_id)` for this
    /// daemon's agent (ADR-0070 §2). `machine_id` must be the
    /// transport-authenticated peer; see [`evaluate_grant_access`].
    pub async fn share_grant_access(
        &self,
        agent_id: &AgentId,
        machine_id: &MachineId,
    ) -> GrantAccess {
        self.owner_trust()
            .grant_access(
                &self.contact_store,
                &self.identity_discovery_cache,
                &self.revocation_set,
                agent_id,
                machine_id,
            )
            .await
    }

    pub(crate) async fn share_grant_access_nonblocking(
        &self,
        agent_id: &AgentId,
        machine_id: &MachineId,
    ) -> crate::owner_trust::NonblockingEval<GrantAccessEval> {
        self.owner_trust()
            .grant_access_nonblocking(
                &self.contact_store,
                &self.identity_discovery_cache,
                &self.revocation_set,
                agent_id,
                machine_id,
            )
            .await
    }

    /// Whether this install's owner has revoked `grant`.
    pub async fn is_share_grant_revoked(&self, grant: &ShareGrant) -> bool {
        self.revocation_set
            .read()
            .await
            .is_share_grant_revoked(&grant.grant_id, &grant.owner)
    }

    /// Sign a new grant with this install's owner key and store it as
    /// issued. Every shared agent must be this daemon's own agent or have a
    /// known certificate from this owner (no re-sharing of others' agents).
    ///
    /// # Errors
    /// No owner key, no grant store, an agent not provably this owner's, an
    /// invalid grant, or a store failure.
    pub async fn issue_share_grant(
        &self,
        grantee: Grantee,
        agents: Vec<AgentId>,
        caps: Vec<ShareCap>,
        not_before: u64,
        expiry: u64,
    ) -> Result<ShareGrant, ShareGrantError> {
        self.issue_share_grant_superseding(grantee, agents, caps, not_before, expiry, None)
            .await
    }

    /// [`Self::issue_share_grant`], and record that the new grant renews
    /// `supersedes`. The link is information only: the named grant is not
    /// changed and stays valid to its own expiry.
    ///
    /// # Errors
    /// As [`Self::issue_share_grant`], and `Invalid` when `supersedes` is not
    /// a grant this install issued to the same grantee, or is revoked.
    pub async fn issue_share_grant_superseding(
        &self,
        grantee: Grantee,
        agents: Vec<AgentId>,
        caps: Vec<ShareCap>,
        not_before: u64,
        expiry: u64,
        supersedes: Option<[u8; 32]>,
    ) -> Result<ShareGrant, ShareGrantError> {
        let owner_key = self.identity.user_keypair().ok_or_else(|| {
            ShareGrantError::Invalid("share grants need an owner identity (user key)".into())
        })?;
        let store = self
            .share_grant_store()
            .ok_or_else(|| ShareGrantError::Store("no grant store installed".into()))?;
        let owner = owner_key.user_id();
        let superseded = match supersedes {
            Some(id) => {
                let old = store.issued(&id).ok_or_else(|| {
                    ShareGrantError::Invalid(
                        "supersedes: this install issued no grant with this id".into(),
                    )
                })?;
                if self.is_share_grant_revoked(&old).await {
                    return Err(ShareGrantError::Invalid(
                        "supersedes: the named grant is revoked".into(),
                    ));
                }
                Some(old)
            }
            None => None,
        };
        {
            let revoked = self.revocation_set.read().await;
            if revoked.revocation_resync_required() {
                return Err(ShareGrantError::Invalid(
                    "cannot issue share grant while revocation resync is required".into(),
                ));
            }
            for agent in &agents {
                if revoked.is_agent_revoked(agent) {
                    return Err(ShareGrantError::Invalid(format!(
                        "agent {} is revoked",
                        hex::encode(agent.as_bytes())
                    )));
                }
            }
        }
        for agent in &agents {
            if !self.agent_is_certified_by(agent, &owner).await {
                return Err(ShareGrantError::Invalid(format!(
                    "agent {} has no known certificate from this owner",
                    hex::encode(agent.as_bytes())
                )));
            }
        }
        let mut grant_id = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut grant_id);
        let grant = ShareGrant::sign(
            owner_key, grant_id, grantee, agents, caps, not_before, expiry,
        )?;
        let link = match &superseded {
            Some(old) => {
                supersedes::check_supersedes(&grant, old)?;
                Some(SignedSupersedes::sign(owner_key, &grant, old.grant_id)?)
            }
            None => None,
        };
        store.accept(grant.clone(), unix_now_secs()).await?;
        if let Some(link) = link {
            store.record_link(grant.grant_id, link).await;
        }
        Ok(grant)
    }

    /// Renew an issued grant (#1350): sign a NEW grant with a new id and
    /// the same grantee, agents and capabilities, valid from `now_unix`
    /// for `ttl_secs` (at most [`MAX_SHARE_GRANT_LIFETIME_SECS`]), and
    /// store it as issued. The old grant is not changed and runs to its
    /// own expiry, so when the renewal is delivered before that expiry the
    /// grantee has no gap. The new grant carries a `supersedes` link to the
    /// old one ([`supersedes`]); a peer that does not know the link gets an
    /// ordinary grant.
    ///
    /// The caller delivers the returned grant, as for
    /// [`Self::issue_share_grant`].
    ///
    /// # Errors
    /// `NotForUs` when this install did not issue `grant_id`; `Invalid`
    /// when the old grant is revoked, `ttl_secs` is 0 or above the cap, or
    /// a shared agent no longer has a known certificate from this owner;
    /// plus the errors of [`Self::issue_share_grant`].
    pub async fn renew_share_grant(
        &self,
        grant_id: &[u8; 32],
        ttl_secs: u64,
        now_unix: u64,
    ) -> Result<ShareGrant, ShareGrantError> {
        if ttl_secs == 0 || ttl_secs > MAX_SHARE_GRANT_LIFETIME_SECS {
            return Err(ShareGrantError::Invalid(format!(
                "ttl_secs must be between 1 and {MAX_SHARE_GRANT_LIFETIME_SECS} (90 days)"
            )));
        }
        let store = self
            .share_grant_store()
            .ok_or_else(|| ShareGrantError::Store("no grant store installed".into()))?;
        let old = store.issued(grant_id).ok_or(ShareGrantError::NotForUs)?;
        if self.is_share_grant_revoked(&old).await {
            return Err(ShareGrantError::Invalid(
                "a revoked grant cannot be renewed".into(),
            ));
        }
        self.issue_share_grant_superseding(
            old.grantee,
            old.agents,
            old.caps.into_iter().collect(),
            now_unix,
            now_unix.saturating_add(ttl_secs),
            Some(old.grant_id),
        )
        .await
    }

    /// Whether `agent` is this daemon's own agent (with a certificate from
    /// `owner`) or has a cached valid certificate chaining to `owner`.
    async fn agent_is_certified_locally_or_in_cache(
        &self,
        agent: &AgentId,
        owner: &UserId,
    ) -> bool {
        let now = unix_now_secs();
        if *agent == self.agent_id() {
            return self.identity.agent_certificate().is_some_and(|cert| {
                crate::owner_trust::certificate_chains_to_owner(owner, agent, cert, false, now)
            });
        }
        let cert = self
            .identity_discovery_cache
            .read()
            .await
            .get(agent)
            .and_then(|entry| entry.agent_certificate.clone());
        cert.is_some_and(|cert| {
            crate::owner_trust::certificate_chains_to_owner(owner, agent, &cert, false, now)
        })
    }

    /// Whether `agent` is this daemon's own agent (with a certificate from
    /// `owner`), has a cached valid certificate chaining to `owner`, or has an
    /// active certificate issued by this owner in the local issuance journal.
    async fn agent_is_certified_by(&self, agent: &AgentId, owner: &UserId) -> bool {
        {
            let revoked = self.revocation_set.read().await;
            if revoked.revocation_resync_required() || revoked.is_agent_revoked(agent) {
                return false;
            }
        }
        let certified = if self
            .agent_is_certified_locally_or_in_cache(agent, owner)
            .await
        {
            true
        } else {
            let now = unix_now_secs();
            self.owner_journal_certificate_for(agent)
                .await
                .is_some_and(|cert| {
                    crate::owner_trust::certificate_chains_to_owner(owner, agent, &cert, false, now)
                })
        };
        if !certified {
            return false;
        }
        let revoked = self.revocation_set.read().await;
        !revoked.revocation_resync_required() && !revoked.is_agent_revoked(agent)
    }

    /// Resolve this owner's certified, non-revoked daemon agents for
    /// `all_own_agents` grants, keeping certificate verification strict
    /// (local agent certificate plus cached verified certificates) and
    /// reporting any excluded roster/local candidates with their reason.
    ///
    /// Riders (`CertMode::Rider`) are never listed in `grant.agents` (cross-owner
    /// rider DMs travel through their host daemons).
    pub async fn resolve_own_grant_agents(
        &self,
    ) -> Result<OwnGrantAgentsResolution, ShareGrantError> {
        let owner_key = self.identity.user_keypair().ok_or_else(|| {
            ShareGrantError::Invalid("share grants need an owner identity (user key)".into())
        })?;
        let owner = owner_key.user_id();
        let roster = self.owner_issued_certificates().await;
        let mut roster_modes: BTreeMap<[u8; 32], crate::profile::CertMode> = BTreeMap::new();
        let mut candidates: BTreeSet<[u8; 32]> = BTreeSet::new();
        let local_agent = self.agent_id();
        candidates.insert(local_agent.0);

        for record in roster {
            let Ok(bytes) = hex::decode(&record.agent_id) else {
                continue;
            };
            let Ok(arr) = <[u8; 32]>::try_from(bytes.as_slice()) else {
                continue;
            };
            roster_modes.insert(arr, record.mode);
            candidates.insert(arr);
        }

        {
            let cache = self.identity_discovery_cache.read().await;
            for (agent_id, entry) in cache.iter() {
                let owns_entry = entry
                    .agent_certificate
                    .as_ref()
                    .and_then(|c| c.user_id().ok())
                    .is_some_and(|u| u == owner);
                if owns_entry {
                    candidates.insert(agent_id.0);
                }
            }
        }

        let revoked_candidates: BTreeSet<[u8; 32]> = {
            let revoked = self.revocation_set.read().await;
            if revoked.revocation_resync_required() {
                return Err(ShareGrantError::Invalid(
                    "cannot resolve own agents while revocation resync is required".into(),
                ));
            }
            candidates
                .iter()
                .copied()
                .filter(|raw| revoked.is_agent_revoked(&AgentId(*raw)))
                .collect()
        };

        let mut agents = Vec::new();
        let mut skipped = Vec::new();
        for raw in candidates {
            let candidate = AgentId(raw);
            if candidate == local_agent {
                if revoked_candidates.contains(&raw) {
                    skipped.push(SkippedOwnAgent {
                        agent_id: hex::encode(candidate.as_bytes()),
                        reason: "revoked".to_string(),
                    });
                } else if self
                    .agent_is_certified_locally_or_in_cache(&candidate, &owner)
                    .await
                {
                    agents.push(candidate);
                } else {
                    skipped.push(SkippedOwnAgent {
                        agent_id: hex::encode(candidate.as_bytes()),
                        reason: "local_agent_not_certified".to_string(),
                    });
                }
                continue;
            }

            if roster_modes.get(&raw) == Some(&crate::profile::CertMode::Rider) {
                skipped.push(SkippedOwnAgent {
                    agent_id: hex::encode(candidate.as_bytes()),
                    reason: "rider_excluded".to_string(),
                });
            } else if revoked_candidates.contains(&raw) {
                skipped.push(SkippedOwnAgent {
                    agent_id: hex::encode(candidate.as_bytes()),
                    reason: "revoked".to_string(),
                });
            } else if self
                .agent_is_certified_locally_or_in_cache(&candidate, &owner)
                .await
            {
                agents.push(candidate);
            } else {
                skipped.push(SkippedOwnAgent {
                    agent_id: hex::encode(candidate.as_bytes()),
                    reason: "certificate_not_in_cache".to_string(),
                });
            }
        }

        if agents.is_empty() {
            return Err(ShareGrantError::Invalid(
                "no certified own daemon agents available to grant".into(),
            ));
        }

        Ok(OwnGrantAgentsResolution { agents, skipped })
    }

    /// Recipients a grant is delivered to: the grantee's known agents
    /// (`Agent(a)` ⇒ `a`; `User(u)` ⇒ cached agents whose certificate names
    /// `u`), each shared agent other than this daemon's, and `extra`.
    pub async fn share_grant_recipients(
        &self,
        grant: &ShareGrant,
        extra: &[AgentId],
    ) -> Vec<AgentId> {
        self.share_grant_recipients_classified(grant, extra)
            .await
            .into_iter()
            .map(|r| r.agent)
            .collect()
    }

    /// [`Self::share_grant_recipients`], with each recipient classified for
    /// ADR 0079: `grantee_side` recipients may get the names-carrying v2
    /// envelope; shared-agent daemons always get v1. An `extra` recipient
    /// is grantee-side only when it is itself one of the grantee's agents;
    /// any other `extra` recipient gets v1.
    pub async fn share_grant_recipients_classified(
        &self,
        grant: &ShareGrant,
        extra: &[AgentId],
    ) -> Vec<GrantRecipient> {
        let mut grantee_side: BTreeSet<[u8; 32]> = BTreeSet::new();
        match grant.grantee {
            Grantee::Agent(agent) => {
                grantee_side.insert(agent.0);
            }
            Grantee::User(user) => {
                let cache = self.identity_discovery_cache.read().await;
                for (agent, entry) in cache.iter() {
                    let names_user = entry
                        .agent_certificate
                        .as_ref()
                        .and_then(|c| c.user_id().ok())
                        .is_some_and(|u| u == user);
                    if names_user {
                        grantee_side.insert(agent.0);
                    }
                }
            }
        }
        let mut out: BTreeSet<[u8; 32]> = grantee_side.iter().copied().collect();
        for agent in grant.agents.iter().chain(extra) {
            out.insert(agent.0);
        }
        out.remove(&self.agent_id().0);
        out.into_iter()
            .map(|id| GrantRecipient {
                agent: AgentId(id),
                // ADR 0079 §1: "shared-agent daemons, which enforce the
                // grant, always get v1" — a shared agent is never
                // grantee-side, even if a certificate also names it on the
                // grantee's side.
                grantee_side: grantee_side.contains(&id) && !grant.agents.iter().any(|a| a.0 == id),
            })
            .collect()
    }

    /// Deliver a grant to each recipient as a durable typed DM, concurrently.
    /// A recipient counts as delivered only on its durable v2 ACK, which its
    /// handler releases once the grant is stored.
    ///
    /// # Missed deliveries: the owner-side outbox (#926)
    ///
    /// Without that ACK the sender retries ([`GRANT_DELIVERY_RETRIES`])
    /// under the same logical request id, which the receiver answers
    /// idempotently (`Duplicate`). A recipient that is still unreachable is
    /// durably queued in the redelivery outbox ([`outbox`]) and retried on
    /// bounded backoff — and promptly when its machine connects again —
    /// until it ACKs, the grant is revoked, or the entry's deadline passes.
    /// ADR-0070 §2's grantee-attached fetch is not implemented: the outbox
    /// closes the same gap with no wire change and no new request type.
    /// Until delivery succeeds, a shared agent's daemon that has not
    /// received the grant grants nothing (fail closed).
    pub async fn deliver_share_grant(
        &self,
        grant: &ShareGrant,
        recipients: &[AgentId],
    ) -> Vec<GrantDelivery> {
        let outbox = self.share_grant_outbox();
        deliver_grant_via(
            grant,
            recipients,
            outbox.as_deref(),
            &self.revocation_set,
            unix_now_secs,
            |recipient, payload, request_id| {
                self.send_share_grant_dm(recipient, payload, request_id, GRANT_DELIVERY_RETRIES)
            },
        )
        .await
    }

    /// [`Self::deliver_share_grant`] with the ADR 0079 names envelope: a
    /// grantee-side recipient whose current verified advert sets ADR 0093
    /// bit 14 (`share_grant_names_v1`) is sent the v2 payload built from
    /// `envelope`; every other recipient — shared-agent daemons, `extra`
    /// recipients, grantees with no (or a bit-less) verified advert — gets
    /// the unchanged v1 payload, so old peers never see the new prefix. When
    /// the grant is a renewal with a `supersedes` link, each recipient whose
    /// advert sets bit 33 gets the v3 envelope with the link.
    pub async fn deliver_share_grant_with_names(
        &self,
        grant: &ShareGrant,
        recipients: &[GrantRecipient],
        envelope: Option<&names::ShareGrantV2>,
    ) -> Vec<GrantDelivery> {
        let link = self
            .share_grant_store()
            .and_then(|store| store.supersedes_link(&grant.grant_id));
        let attachment = envelope.map(names::ShareGrantV2::attachment);
        let capability_store = self.capability_store();
        let plan = self
            .grant_envelope_choice(recipients, envelope.is_some())
            .into_iter()
            .map(|(recipient, with_names)| {
                let takes_link = capability_store.verified_registry_supports(
                    &recipient,
                    crate::dm::CapabilityRegistry::SHARE_GRANT_SUPERSEDES_V1,
                ) == Some(true);
                let sections = GrantSections {
                    names: attachment.clone().filter(|_| with_names),
                    supersedes: link.clone().filter(|_| takes_link),
                };
                (recipient, sections)
            })
            .collect();
        let outbox = self.share_grant_outbox();
        deliver_grant_sections(
            grant,
            plan,
            outbox.as_deref(),
            &self.revocation_set,
            unix_now_secs,
            |recipient, payload, request_id| {
                self.send_share_grant_dm(recipient, payload, request_id, GRANT_DELIVERY_RETRIES)
            },
        )
        .await
    }

    /// The envelope each recipient gets ([`choose_grant_envelopes`]), with
    /// this daemon's verified capability adverts as the bit-14 evidence.
    #[must_use]
    pub fn grant_envelope_choice(
        &self,
        recipients: &[GrantRecipient],
        has_envelope: bool,
    ) -> Vec<(AgentId, bool)> {
        let capability_store = self.capability_store();
        choose_grant_envelopes(recipients, has_envelope, |agent| {
            capability_store.verified_registry_supports(
                agent,
                crate::dm::CapabilityRegistry::SHARE_GRANT_NAMES_V1,
            )
        })
    }

    /// One durable typed-DM grant send; `Ok` only on the durable v2 ACK. A
    /// refusal ACK is the final [`GrantSendError::Refused`].
    async fn send_share_grant_dm(
        &self,
        recipient: AgentId,
        payload: Vec<u8>,
        request_id: [u8; 16],
        max_retries: u8,
    ) -> Result<(), GrantSendError> {
        let config = crate::dm::DmSendConfig {
            require_durable_app_ack: true,
            prefer_raw_quic_if_connected: false,
            logical_request_id: Some(request_id),
            max_retries,
            ..crate::dm::DmSendConfig::default()
        };
        self.send_direct_with_config(&recipient, payload, config)
            .await
            .map(|_| ())
            .map_err(GrantSendError::from)
    }

    /// Install the owner-side grant redelivery outbox (#926; the daemon does
    /// this once at startup).
    pub fn install_share_grant_outbox(&self, outbox: Arc<outbox::GrantRedeliveryOutbox>) {
        self.owner_trust().install_share_grant_outbox(outbox);
    }

    /// The installed grant redelivery outbox, if any.
    #[must_use]
    pub fn share_grant_outbox(&self) -> Option<Arc<outbox::GrantRedeliveryOutbox>> {
        self.owner_trust().share_grant_outbox()
    }

    /// One redelivery-outbox pass (see
    /// [`outbox::GrantRedeliveryOutbox::step`]). `None` when no outbox is
    /// installed.
    pub async fn share_grant_outbox_step(&self) -> Option<outbox::OutboxStepReport> {
        let outbox = self.share_grant_outbox()?;
        Some(
            outbox
                .step(
                    unix_now_secs(),
                    &self.revocation_set,
                    |recipient, payload, request_id| {
                        self.send_share_grant_dm(
                            recipient,
                            payload,
                            request_id,
                            outbox::OUTBOX_SEND_RETRIES,
                        )
                    },
                )
                .await,
        )
    }

    /// `machine` connected: make every queued grant delivery to an agent
    /// known to run on it due now. Cheap when the outbox is empty.
    pub async fn nudge_share_grant_outbox_for_machine(&self, machine: &MachineId) -> bool {
        let Some(outbox) = self.share_grant_outbox() else {
            return false;
        };
        if outbox.is_empty() {
            return false;
        }
        let agents: Vec<AgentId> = self
            .identity_discovery_cache
            .read()
            .await
            .values()
            .filter(|entry| entry.machine_id == *machine)
            .map(|entry| entry.agent_id)
            .filter(|agent| outbox.has_recipient(agent))
            .collect();
        !agents.is_empty() && outbox.nudge(&agents, unix_now_secs())
    }

    /// #1158: `agent`'s verified capability advert arrived. Make every
    /// queued grant delivery to it due now.
    pub fn nudge_share_grant_outbox_for_agent(&self, agent: &AgentId) -> bool {
        self.share_grant_outbox()
            .is_some_and(|outbox| outbox.nudge(&[*agent], unix_now_secs()))
    }

    /// Revoke an issued grant (owner key only): sign a
    /// [`crate::revocation::RevokedSubject::ShareGrant`] record, apply it
    /// locally (effective at the next evaluation, no restart), durably
    /// persist `revocations-v3.bin`, drop the grant's queued redeliveries
    /// (#926; see [`record_local_share_grant_revocation`]), and publish the
    /// v3 set.
    ///
    /// The revocation names `(grant_id, this owner)`, so it can only ever
    /// revoke a grant this owner signed (from any of its installs). It also
    /// signs the grant's `expiry` as its GC horizon, taken from the issued
    /// grant held here; for a grant this install does not hold the horizon
    /// is `u64::MAX` (never collected), so a revocation can never lapse
    /// while its grant could still be honoured.
    ///
    /// # Errors
    /// No owner key, a signing/verification failure, or `Store` when the
    /// revocation or the outbox removal is not durable (a 5xx to the API
    /// caller; retrying is idempotent).
    pub async fn revoke_share_grant(
        &self,
        grant_id: [u8; 32],
        reason: Option<String>,
    ) -> Result<crate::revocation::RevocationRecord, ShareGrantError> {
        let owner_key = self.identity.user_keypair().ok_or_else(|| {
            ShareGrantError::Invalid("revoking a grant needs the owner key".into())
        })?;
        let owner = owner_key.user_id();
        let grant_expiry = self
            .share_grant_store()
            .and_then(|store| store.issued(&grant_id))
            .filter(|grant| grant.owner == owner)
            .map_or(u64::MAX, |grant| grant.expiry);
        let subject = crate::revocation::RevokedSubject::ShareGrant(
            crate::revocation::ShareGrantRevocation {
                grant_id,
                owner,
                grant_expiry,
            },
        );
        let record = crate::revocation::RevocationRecord::sign(
            subject,
            owner_key.public_key(),
            owner_key.secret_key(),
            unix_now_secs(),
            reason,
        )
        .map_err(|e| ShareGrantError::BadSignature(e.to_string()))?;
        let outbox = self.share_grant_outbox();
        let durable = record_local_share_grant_revocation(
            record.clone(),
            &self.revocation_set,
            self.identity_dir.as_deref(),
            outbox.as_deref(),
        )
        .await;
        // Publish even when a local write failed: the revocation is in force
        // here and the owner's other installs should learn it. The caller
        // still gets the error (a 5xx), and a retry rewrites both files.
        if let Some(rt) = &self.gossip_runtime {
            let (publish_lock, snapshot_preempt) = {
                let set = self.revocation_set.read().await;
                (set.publish_lock(), set.snapshot_preempt())
            };
            // Drop the pre-emption guard as soon as the lock is acquired so
            // queued snapshots wait on the lock instead of burning bucket tokens.
            let _one_round = {
                let _preempt = snapshot_preempt.raise();
                publish_lock.lock().await
            };
            let records = self.revocation_set.read().await.share_grant_records();
            if let Ok(batches) = crate::revocation::encode_revocation_batches(&records) {
                for bytes in batches {
                    let _ = rt
                        .pubsub()
                        .publish(
                            crate::REVOCATION_V3_TOPIC.to_string(),
                            bytes::Bytes::from(bytes),
                        )
                        .await;
                }
            }
        }
        durable.map(|()| record)
    }
}

/// [`crate::Agent::revoke_share_grant`], then schedule the best-effort
/// direct revocation push (#1003, ADR 0080 archived, slot A03) to the
/// grant's recipients whose current verified advert sets
/// `grant_revocation_push_v1`. The push runs in the background and is
/// never waited for; the `x0x.revocation.v3` gossip carrier (published by
/// the revoke) stays the backstop. No push is scheduled when the
/// revocation was not durable (the caller's retry pushes) or when this
/// install does not hold the issued grant (then no recipient set is
/// computable, and gossip alone revokes it).
///
/// # Errors
/// As [`crate::Agent::revoke_share_grant`].
pub async fn revoke_share_grant_pushing(
    agent: &std::sync::Arc<crate::Agent>,
    grant_id: [u8; 32],
    reason: Option<String>,
) -> Result<
    (
        crate::revocation::RevocationRecord,
        crate::revocation_push::GrantRevocationPushReport,
    ),
    ShareGrantError,
> {
    let grant = agent
        .share_grant_store()
        .and_then(|store| store.issued(&grant_id));
    let record = agent.revoke_share_grant(grant_id, reason).await?;
    let report = match &grant {
        Some(grant) => {
            crate::revocation_push::schedule_share_grant_revocation_push(agent, &record, grant)
                .await
        }
        None => crate::revocation_push::GrantRevocationPushReport::default(),
    };
    Ok((record, report))
}

/// Record a LOCAL share-grant revocation (#926): under the outbox's
/// revocation barrier, insert `record`, write `revocations-v3.bin` durably,
/// and durably drop the grant's queued deliveries.
///
/// The barrier waits for a concurrent pass's sends to return (bounded by
/// [`outbox::GRANT_SEND_DEADLINE`]) and keeps a new pass from starting until
/// the revocation is in the set, so this install makes no new send or
/// enqueue of the grant after this returns. A DM already on the wire is
/// dropped by its receiver when the revocation arrives (see [`outbox`]).
///
/// Returns `Ok` only when BOTH writes are durable, so `DELETE /grants/:id`
/// never answers success for a revocation a restart would forget (which
/// would let the reloaded outbox redeliver the grant). The in-memory
/// revocation and removal stand either way (fail closed for this run), and
/// a retry is idempotent and rewrites both files.
///
/// # Errors
/// `BadSignature` if the record does not verify; `Store` if either write
/// failed.
pub async fn record_local_share_grant_revocation(
    record: crate::revocation::RevocationRecord,
    revocation_set: &RwLock<RevocationSet>,
    identity_dir: Option<&std::path::Path>,
    outbox: Option<&outbox::GrantRedeliveryOutbox>,
) -> Result<(), ShareGrantError> {
    let grant_id = match &record.subject {
        crate::revocation::RevokedSubject::ShareGrant(subject) => Some(subject.grant_id),
        _ => None,
    };
    let _barrier = match outbox {
        Some(outbox) => Some(outbox.revocation_barrier().await),
        None => None,
    };
    // ADR 0115 §5: the same future bound as every carrier,
    // so a fast clock cannot store a record the next load would drop.
    {
        let mut set = revocation_set.write().await;
        let inserted = set
            .verify_and_insert_at(record, None, crate::Agent::unix_timestamp_secs())
            .map_err(|e| ShareGrantError::BadSignature(e.to_string()))?;
        if inserted {
            set.note_local_publish();
        }
    }
    let mut failures = Vec::new();
    if let Err(e) =
        crate::persist_share_grant_revocations_durable(revocation_set, identity_dir).await
    {
        failures.push(e.to_string());
    }
    if let (Some(outbox), Some(grant_id)) = (outbox, grant_id) {
        if let Err(e) = outbox.remove_grant(&grant_id).await {
            failures.push(e.to_string());
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        let joined = failures.join("; ");
        tracing::error!("share-grant revocation not durable: {joined}");
        Err(ShareGrantError::Store(format!(
            "revocation is in force until restart but not durable: {joined}"
        )))
    }
}

pub mod data_read;
pub mod names;
pub mod outbox;
pub mod refusal;
pub mod supersedes;

#[cfg(test)]
mod tests;
