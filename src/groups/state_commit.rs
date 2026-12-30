//! State-commit chain for named groups (Phase D.3).
//!
//! Design source of truth: `docs/design/named-groups-full-model.md`.
//!
//! Provides a stable [`GroupGenesis`] and an evolving, authority-signed
//! [`GroupStateCommit`]. Every privileged state-changing action in the
//! group control plane produces a new commit whose `state_hash` commits
//! to:
//!
//! - the stable `group_id`
//! - a monotonic `revision`
//! - the previous `state_hash` (for chain linking)
//! - the roster root (active + banned members, role, state)
//! - the policy hash
//! - the public metadata hash (name / description / tags / avatar / banner)
//! - an optional security binding (e.g. GSS `secret_epoch` for the interim
//!   v1 secure model — see `docs/primers/groups.md` for the honest scope of
//!   what GSS provides)
//!
//! Apply-side validation ([`validate_apply`]) enforces:
//!
//! 1. **Exact successor revision** — a new event must have
//!    `revision == current + 1`. A used revision is refused as stale; a
//!    revision further ahead is refused as an invariant violation.
//! 2. **Prev-hash chain** — `prev_state_hash` must equal the current
//!    `state_hash` of the local `GroupInfo`.
//! 3. **Authority** — the signer's role at the local view must permit the
//!    action (e.g. Admin or legacy Owner for privileged group changes).
//! 4. **Signature** — the event is signed by the advertised signer's
//!    ML-DSA-65 key, and the `committed_by` field binds the actor.
//! 5. **Withdrawal terminality** — once a group is marked withdrawn by a
//!    higher revision, later stale events are rejected; live → withdrawn
//!    commits require explicit terminal-event validation.
//!
//! Relays may republish exact signed commits and cards but **cannot mint**
//! new revisions unless they are also authorised group-state authorities.

use crate::groups::member::{GroupMember, GroupMemberState, GroupRole};
use crate::groups::policy::GroupPolicy;
use crate::identity::AgentKeypair;
use ant_quic::crypto::raw_public_keys::pqc::{
    sign_with_ml_dsa, verify_with_ml_dsa, MlDsaSignature,
};
use ant_quic::MlDsaPublicKey;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Domain-separation tag for `GroupStateCommit::state_hash` computation.
pub const STATE_COMMIT_DOMAIN: &[u8] = b"x0x.group.state-commit.v1";

/// Domain-separation tag for authority-signed `GroupCard` payloads.
pub const CARD_SIGNATURE_DOMAIN: &[u8] = b"x0x.group.card.v1";

/// Domain-separation tag for signed group control-plane events.
pub const EVENT_SIGNATURE_DOMAIN: &[u8] = b"x0x.group.event.v1";

/// Default public-card validity window, in seconds.
/// Cards past `expires_at` are cache-cleanup candidates; this is **not** the
/// primary validity mechanism — higher signed revisions supersede lower ones
/// immediately.
pub const DEFAULT_CARD_TTL_SECS: u64 = 24 * 60 * 60;

fn blake3_hex(input: &[u8]) -> String {
    hex::encode(blake3::hash(input).as_bytes())
}

/// Compute the canonical roster root for a group's `members_v2` map.
///
/// Only **access-bearing** entries contribute: `Active` members (with their
/// role) and `Banned` entries (so ban state is part of the commit).
/// `Removed` and `Pending` entries are excluded because they do not
/// currently affect effective access.
///
/// ADR-0038: an entry carrying a roster-embedded `AgentCertificate`
/// additionally contributes its BLAKE3 digest as a `#<hex>` suffix, so the
/// signed commit covers the exact certificate the member was admitted
/// under (committed evidence — Codex design review constraint 2). Entries
/// without a certificate hash byte-identically to the pre-0038 v1 format,
/// so legacy chains are unaffected.
#[must_use]
pub fn compute_roster_root(members_v2: &BTreeMap<String, GroupMember>) -> String {
    let mut entries: Vec<(&str, GroupRole, GroupMemberState, Option<String>)> = members_v2
        .iter()
        .filter(|(_, m)| matches!(m.state, GroupMemberState::Active | GroupMemberState::Banned))
        .map(|(id, m)| {
            (
                id.as_str(),
                m.role,
                m.state,
                // A digest-only member and its byte-bearing form hash the same: the
                // bytes' digest first, the stored digest otherwise.
                m.certificate
                    .as_ref()
                    .map(crate::groups::owner_cert::certificate_digest_hex)
                    .or(m.certificate_digest.clone()),
            )
        })
        .collect();
    roster_root_from_entries(&mut entries)
}

pub(crate) fn roster_root_from_entries(
    entries: &mut [(&str, GroupRole, GroupMemberState, Option<String>)],
) -> String {
    // `(id, role, state)` is the v1 canonical roster entry; `#<digest>` is
    // the ADR-0038 cert-binding suffix, present ONLY when the entry carries
    // a certificate. KeyPackage incarnation hashes are authenticated by the
    // add commit's signed `security_binding`; changing the v1 portion would
    // partition older peers.
    entries.sort_by(|a, b| a.0.cmp(b.0));
    let mut buf = Vec::with_capacity(entries.len() * 48 + 16);
    buf.extend_from_slice(b"x0x.roster-root.v1");
    for (id, role, state, cert_digest) in entries.iter() {
        buf.push(b'|');
        buf.extend_from_slice(id.as_bytes());
        buf.push(b':');
        buf.push(role_byte(*role));
        buf.push(state_byte(*state));
        if let Some(digest) = cert_digest {
            buf.push(b'#');
            buf.extend_from_slice(digest.as_bytes());
        }
    }
    blake3_hex(&buf)
}

/// Minimal, verifiable roster projection captured alongside a retained commit:
/// exactly the `(role, state)` tuples that feed [`compute_roster_root`]
/// (`Active` + `Banned` members). Sufficient to answer "what did the signed
/// roster say at revision N" and to re-derive the commit's `roster_root`
/// independently — without having witnessed every prior commit.
#[derive(Debug, Clone, Eq, Serialize, Deserialize)]
pub struct RosterMemberSnapshot {
    pub role: GroupRole,
    pub state: GroupMemberState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub treekem_key_package_hash: Option<String>,
    /// ADR-0038: BLAKE3 digest of the roster-embedded `AgentCertificate`,
    /// when the entry carries one (legacy snapshots deserialize without it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_digest: Option<String>,
    /// #1023: the seat's `AgentCertificate` bytes, when the projection was
    /// captured from a byte-bearing seat, so certificates travel with the
    /// retained-commit snapshots a chain serves. Root derivation ignores
    /// the bytes (a byte-bearing seat and its digest-only form hash
    /// identically), so the signed `roster_root` never moves; legacy
    /// payloads decode without the field and peers that do not know the
    /// field ignore it. Encoded as base64(bincode) — the same bytes
    /// [`crate::groups::owner_cert::certificate_digest_hex`] hashes — so
    /// one seat adds about 10 KB to a link instead of the about 26 KB the
    /// default JSON array-of-numbers form costs. Only the newest
    /// [`RETAINED_CERT_CARRY_LINKS`] retained commits keep the bytes.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "certificate_b64"
    )]
    pub certificate: Option<crate::identity::AgentCertificate>,
}

/// #1023: equality is COMMITTED-STATE equality — the fields that identify
/// the committed seat: role, state, TreeKEM key-package hash and the
/// certificate digest the signed roster root hashes (the TreeKEM hash is
/// kept from the old derived equality and is authenticated by the add
/// commit's signed `security_binding`). The `certificate` carriage bytes are
/// deliberately excluded: a byte-bearing snapshot and its digest-only
/// form describe the same committed seat (they hash identically), so
/// whole-snapshot comparisons — the self-rebind link check
/// (`cert_rebind::is_self_rebind_link`), the bootstrap serving guard —
/// stay stable across nodes and versions that hold different byte sets.
/// The bytes themselves stay digest-anchored at every install site.
impl PartialEq for RosterMemberSnapshot {
    fn eq(&self, other: &Self) -> bool {
        self.role == other.role
            && self.state == other.state
            && self.treekem_key_package_hash == other.treekem_key_package_hash
            && self.certificate_digest == other.certificate_digest
    }
}

/// #1023: how many NEWEST retained commits keep their snapshot
/// certificate bytes — the TERMINAL LINK PLUS ONE (Engineer ruling 2 Nov
/// 2026 14:27 GMT, over the 31 Oct 23:52 head-link-only form): the chain a
/// JoinResult serves holds only links STRICTLY BEFORE the terminal
/// revision (`intervening_chain_from`), so with a one-link window those
/// links are always digest-only and no production path delivers the bytes
/// to a gap joiner. Two links keep the newest SERVED link byte-bearing
/// while the terminal link still covers catch-up and
/// `GET /groups/:id/state/commits` readers; older links age to digest-only
/// when a new commit is retained. A node that adopted or hydrated while a
/// link still carried bytes keeps what it SEATED, so nothing seated is
/// lost — the bound only stops the persisted and served log from copying
/// every seat's certificate into every commit forever.
pub const RETAINED_CERT_CARRY_LINKS: usize = 2;

mod certificate_b64 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(
        certificate: &Option<crate::identity::AgentCertificate>,
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        use base64::Engine as _;
        match certificate {
            None => serializer.serialize_none(),
            Some(cert) => serializer.serialize_str(
                &base64::engine::general_purpose::STANDARD
                    .encode(bincode::serialize(cert).map_err(serde::ser::Error::custom)?),
            ),
        }
    }

    pub fn deserialize<'de, D>(
        deserializer: D,
    ) -> Result<Option<crate::identity::AgentCertificate>, D::Error>
    where
        D: Deserializer<'de>,
    {
        use base64::Engine as _;
        let Some(encoded) = Option::<String>::deserialize(deserializer)? else {
            return Ok(None);
        };
        // Cap the string before decode: a certificate is under 8 KiB of bincode.
        if encoded.len() > 90_000 {
            return Err(serde::de::Error::custom(
                "snapshot certificate string exceeds the carry limit",
            ));
        }
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(encoded.as_bytes())
            .map_err(serde::de::Error::custom)?;
        // Annotate the target: without it, inference binds the call to the
        // function's Option<AgentCertificate> return and bincode reads the
        // certificate's first byte as an Option tag. The limit bounds the
        // decode of peer-supplied bytes (a certificate is ~7 KiB).
        use bincode::Options as _;
        let certificate: crate::identity::AgentCertificate = bincode::options()
            .with_fixint_encoding()
            .with_limit(64 * 1024)
            .deserialize(&bytes)
            .map_err(serde::de::Error::custom)?;
        Ok(Some(certificate))
    }
}

/// Project the roster-root-relevant view of a roster: `Active` + `Banned`
/// members with their `(role, state)`. Mirrors [`compute_roster_root`]'s
/// filter exactly so [`roster_root_of_projection`] re-derives the same root.
#[must_use]
pub fn roster_projection(
    members_v2: &BTreeMap<String, GroupMember>,
) -> BTreeMap<String, RosterMemberSnapshot> {
    members_v2
        .iter()
        .filter(|(_, m)| matches!(m.state, GroupMemberState::Active | GroupMemberState::Banned))
        .map(|(id, m)| {
            (
                id.clone(),
                RosterMemberSnapshot {
                    role: m.role,
                    state: m.state,
                    treekem_key_package_hash: m.treekem_key_package_hash.clone(),
                    certificate_digest: m
                        .certificate
                        .as_ref()
                        .map(crate::groups::owner_cert::certificate_digest_hex)
                        .or(m.certificate_digest.clone()),
                    certificate: m.certificate.clone(),
                },
            )
        })
        .collect()
}

/// Re-derive the roster root from a projection (see [`roster_projection`]).
#[must_use]
pub fn roster_root_of_projection(projection: &BTreeMap<String, RosterMemberSnapshot>) -> String {
    let mut entries: Vec<(&str, GroupRole, GroupMemberState, Option<String>)> = projection
        .iter()
        .map(|(id, snap)| {
            (
                id.as_str(),
                snap.role,
                snap.state,
                snap.certificate_digest.clone(),
            )
        })
        .collect();
    roster_root_from_entries(&mut entries)
}

/// #1023: the projection with certificate BYTES stripped. The certificate
/// carrier is the retained-commit chain — the newest
/// [`RETAINED_CERT_CARRY_LINKS`] links a node serves through state commits,
/// catch-up, `GET /groups/:id/state/commits` and a JoinResult's served
/// chain (the builder strips the bytes only past the direct-message
/// budget). An invite LINK is not a carrier, and its DM budget is
/// size-bound by design (#469 A1: "no certificate BYTES"), so the v4
/// invite base roster embeds this form. The committed digests — and so the
/// root the invite recomputes — are identical either way.
#[must_use]
pub fn roster_projection_digest_only(
    members_v2: &BTreeMap<String, GroupMember>,
) -> BTreeMap<String, RosterMemberSnapshot> {
    roster_projection(members_v2)
        .into_iter()
        .map(|(id, mut snap)| {
            snap.certificate = None;
            (id, snap)
        })
        .collect()
}

/// A retained, applied state commit paired with the roster projection it
/// effected (issue #111). Each entry is independently verifiable: recomputing
/// the root over `roster` yields `commit.roster_root` (see
/// [`RetainedCommit::roster_root_consistent`]). Retained entries let
/// verification and governance integrators answer roster-at-revision questions
/// long after the fact, which the head-only `GroupInfo` snapshot cannot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetainedCommit {
    pub commit: GroupStateCommit,
    pub roster: BTreeMap<String, RosterMemberSnapshot>,
    /// #458 r4: the public metadata the commit sealed over. Retained
    /// entries predating this field decode as `None`; adoption chains can
    /// only be served (and verified) when every link carries it.
    #[serde(default)]
    pub meta: Option<GroupPublicMeta>,
}

impl RetainedCommit {
    /// Capture a retained entry from a just-committed roster and the signed
    /// commit that produced it. `members_v2` must already reflect the
    /// committed state.
    #[must_use]
    pub fn capture(
        commit: GroupStateCommit,
        members_v2: &BTreeMap<String, GroupMember>,
        meta: GroupPublicMeta,
    ) -> Self {
        Self {
            roster: roster_projection(members_v2),
            commit,
            meta: Some(meta),
        }
    }

    /// True iff the retained roster projection re-derives the commit's signed
    /// `roster_root` — i.e. the entry is internally consistent and was not
    /// corrupted at rest.
    #[must_use]
    pub fn roster_root_consistent(&self) -> bool {
        roster_root_of_projection(&self.roster) == self.commit.roster_root
    }
}

/// Compute the canonical policy hash.
#[must_use]
pub fn compute_policy_hash(policy: &GroupPolicy) -> String {
    let bytes = bincode::serialize(policy).unwrap_or_default();
    let mut buf = Vec::with_capacity(bytes.len() + 32);
    buf.extend_from_slice(b"x0x.policy-hash.v1");
    buf.extend_from_slice(&bytes);
    blake3_hex(&buf)
}

/// Compute the canonical public-metadata hash.
#[must_use]
pub fn compute_public_meta_hash(meta: &GroupPublicMeta) -> String {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(b"x0x.public-meta.v1");
    push_len_prefixed(&mut buf, meta.name.as_bytes());
    push_len_prefixed(&mut buf, meta.description.as_bytes());
    let mut tags_sorted = meta.tags.clone();
    tags_sorted.sort();
    tags_sorted.dedup();
    buf.extend_from_slice(&(tags_sorted.len() as u32).to_le_bytes());
    for tag in &tags_sorted {
        push_len_prefixed(&mut buf, tag.as_bytes());
    }
    push_len_prefixed(
        &mut buf,
        meta.avatar_url.as_deref().unwrap_or("").as_bytes(),
    );
    push_len_prefixed(
        &mut buf,
        meta.banner_url.as_deref().unwrap_or("").as_bytes(),
    );
    // An absent Home digest hashes byte-identically to the pre-ADR-0038 form.
    if let Some(home_digest) = meta.home_digest.as_deref() {
        buf.push(b'#');
        push_len_prefixed(&mut buf, home_digest.as_bytes());
    }
    blake3_hex(&buf)
}

/// Canonical BLAKE3-256 (hex) commitment over a group's Home metadata —
/// the value [`GroupPublicMeta::home_digest`] carries into the signed
/// state hash. Length-prefixed field encoding, stable across field order.
#[must_use]
pub fn compute_home_digest(home: &super::HomeMetadata) -> String {
    let mut buf = Vec::with_capacity(128);
    buf.extend_from_slice(b"x0x.home-meta.v1");
    push_len_prefixed(&mut buf, home.primary_agent.as_bytes());
    buf.extend_from_slice(&(home.placements.len() as u32).to_le_bytes());
    for (agent, placement) in &home.placements {
        push_len_prefixed(&mut buf, agent.as_bytes());
        buf.push(u8::from(*placement == super::MemberPlacement::Roaming));
    }
    buf.extend_from_slice(&home.provisioned_at_ms.to_le_bytes());
    blake3_hex(&buf)
}

/// Compose the final `state_hash` from its parts.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn compute_state_hash(
    group_id: &str,
    revision: u64,
    prev_state_hash: Option<&str>,
    roster_root: &str,
    policy_hash: &str,
    public_meta_hash: &str,
    security_binding: Option<&str>,
    withdrawn: bool,
) -> String {
    let mut buf = Vec::with_capacity(512);
    buf.extend_from_slice(STATE_COMMIT_DOMAIN);
    push_len_prefixed(&mut buf, group_id.as_bytes());
    buf.extend_from_slice(&revision.to_le_bytes());
    push_len_prefixed(&mut buf, prev_state_hash.unwrap_or("").as_bytes());
    push_len_prefixed(&mut buf, roster_root.as_bytes());
    push_len_prefixed(&mut buf, policy_hash.as_bytes());
    push_len_prefixed(&mut buf, public_meta_hash.as_bytes());
    push_len_prefixed(&mut buf, security_binding.unwrap_or("").as_bytes());
    buf.push(if withdrawn { 1 } else { 0 });
    blake3_hex(&buf)
}

fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    buf.extend_from_slice(bytes);
}

pub(crate) fn role_byte(role: GroupRole) -> u8 {
    match role {
        GroupRole::Owner => 4,
        GroupRole::Admin => 3,
        GroupRole::Moderator => 2,
        GroupRole::Member => 1,
        GroupRole::Guest => 0,
        GroupRole::Unknown => u8::MAX,
    }
}

pub(crate) fn state_byte(state: GroupMemberState) -> u8 {
    match state {
        GroupMemberState::Active => 1,
        GroupMemberState::Banned => 2,
        GroupMemberState::Removed => 3,
        GroupMemberState::Pending => 4,
        GroupMemberState::Unknown => u8::MAX,
    }
}

/// Immutable genesis record for a group.
///
/// The stable `group_id` is derived from `(creator_agent_id, created_at,
/// creation_nonce)` via BLAKE3 and never changes, regardless of rename or
/// roster churn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupGenesis {
    /// Stable hex group identifier. Never changes for the lifetime of the group.
    pub group_id: String,
    /// Hex agent_id of the creator.
    pub creator_agent_id: String,
    /// Unix milliseconds at creation.
    pub created_at: u64,
    /// 32-byte hex random nonce so two groups created at the same ms by the
    /// same creator still get distinct ids.
    pub creation_nonce: String,
}

impl GroupGenesis {
    /// Create a new genesis record and derive its stable `group_id`.
    #[must_use]
    pub fn new(creator_agent_id: String, created_at: u64) -> Self {
        let nonce = {
            use rand::RngCore;
            let mut n = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut n);
            hex::encode(n)
        };
        let group_id = Self::derive_group_id(&creator_agent_id, created_at, &nonce);
        Self {
            group_id,
            creator_agent_id,
            created_at,
            creation_nonce: nonce,
        }
    }

    /// Reconstruct a genesis record from known components (e.g. when
    /// migrating from legacy blobs where `mls_group_id` is already the stable
    /// id).
    #[must_use]
    pub fn with_existing_id(
        group_id: String,
        creator_agent_id: String,
        created_at: u64,
        creation_nonce: String,
    ) -> Self {
        Self {
            group_id,
            creator_agent_id,
            created_at,
            creation_nonce,
        }
    }

    /// Derive a stable `group_id` from creator + timestamp + nonce.
    #[must_use]
    pub fn derive_group_id(creator_agent_id: &str, created_at: u64, nonce: &str) -> String {
        let mut buf = Vec::with_capacity(128);
        buf.extend_from_slice(b"x0x.group.genesis.v1");
        push_len_prefixed(&mut buf, creator_agent_id.as_bytes());
        buf.extend_from_slice(&created_at.to_le_bytes());
        push_len_prefixed(&mut buf, nonce.as_bytes());
        blake3_hex(&buf)
    }
}

/// Public metadata that contributes to the state hash.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupPublicMeta {
    pub name: String,
    pub description: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub avatar_url: Option<String>,
    #[serde(default)]
    pub banner_url: Option<String>,
    /// ADR-0038 review fix 1: BLAKE3 commitment over the group's Home
    /// metadata (`GroupInfo::home`), when present. Including this digest
    /// in the signed state hash makes injected/forged Home metadata
    /// (primary-agent claims) fail state-hash validation instead of
    /// persisting unsigned. `None` (every legacy group and every non-Home
    /// group) hashes exactly as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub home_digest: Option<String>,
}

/// A signed commitment to the current valid group state.
///
/// Each transition through [`validate_apply`] produces a new
/// `GroupStateCommit` whose `state_hash` supersedes the previous one.
/// Higher revisions supersede lower ones **immediately**; stale commits
/// are rejected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupStateCommit {
    pub group_id: String,
    pub revision: u64,
    #[serde(default)]
    pub prev_state_hash: Option<String>,
    pub roster_root: String,
    pub policy_hash: String,
    pub public_meta_hash: String,
    #[serde(default)]
    pub security_binding: Option<String>,
    pub state_hash: String,
    #[serde(default)]
    pub withdrawn: bool,
    pub committed_by: String,
    pub committed_at: u64,
    /// Hex ML-DSA-65 public key of the signer (for verification without a
    /// separate key-lookup path).
    pub signer_public_key: String,
    /// Hex ML-DSA-65 signature over the canonical commit bytes.
    pub signature: String,
}

impl GroupStateCommit {
    /// Bytes that are signed by `signer` to produce the `signature` field.
    #[must_use]
    pub fn signable_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(512);
        buf.extend_from_slice(STATE_COMMIT_DOMAIN);
        push_len_prefixed(&mut buf, self.group_id.as_bytes());
        buf.extend_from_slice(&self.revision.to_le_bytes());
        push_len_prefixed(
            &mut buf,
            self.prev_state_hash.as_deref().unwrap_or("").as_bytes(),
        );
        push_len_prefixed(&mut buf, self.roster_root.as_bytes());
        push_len_prefixed(&mut buf, self.policy_hash.as_bytes());
        push_len_prefixed(&mut buf, self.public_meta_hash.as_bytes());
        push_len_prefixed(
            &mut buf,
            self.security_binding.as_deref().unwrap_or("").as_bytes(),
        );
        buf.push(if self.withdrawn { 1 } else { 0 });
        push_len_prefixed(&mut buf, self.state_hash.as_bytes());
        push_len_prefixed(&mut buf, self.committed_by.as_bytes());
        buf.extend_from_slice(&self.committed_at.to_le_bytes());
        buf
    }

    /// Produce a signed commit from the working state fields and an actor
    /// keypair. The caller must have already computed the final `state_hash`
    /// consistent with the `roster_root` / `policy_hash` / `public_meta_hash`
    /// / `security_binding` / `withdrawn` inputs.
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        group_id: String,
        revision: u64,
        prev_state_hash: Option<String>,
        roster_root: String,
        policy_hash: String,
        public_meta_hash: String,
        security_binding: Option<String>,
        withdrawn: bool,
        committed_at: u64,
        keypair: &AgentKeypair,
    ) -> Result<Self, ApplyError> {
        let committed_by = hex::encode(keypair.agent_id().as_bytes());
        let signer_public_key = hex::encode(keypair.public_key().as_bytes());
        let state_hash = compute_state_hash(
            &group_id,
            revision,
            prev_state_hash.as_deref(),
            &roster_root,
            &policy_hash,
            &public_meta_hash,
            security_binding.as_deref(),
            withdrawn,
        );

        let mut commit = Self {
            group_id,
            revision,
            prev_state_hash,
            roster_root,
            policy_hash,
            public_meta_hash,
            security_binding,
            state_hash,
            withdrawn,
            committed_by,
            committed_at,
            signer_public_key,
            signature: String::new(),
        };
        let sig = sign_with_ml_dsa(keypair.secret_key(), &commit.signable_bytes())
            .map_err(|e| ApplyError::InvalidSignature(format!("{e:?}")))?;
        commit.signature = hex::encode(sig.as_bytes());
        Ok(commit)
    }

    /// Verify the commit's internal structure:
    /// - `state_hash` is consistent with the component hashes.
    /// - `signature` verifies under `signer_public_key`.
    /// - `committed_by` matches the AgentId derived from `signer_public_key`.
    pub fn verify_structure(&self) -> Result<(), ApplyError> {
        let expected = compute_state_hash(
            &self.group_id,
            self.revision,
            self.prev_state_hash.as_deref(),
            &self.roster_root,
            &self.policy_hash,
            &self.public_meta_hash,
            self.security_binding.as_deref(),
            self.withdrawn,
        );
        if expected != self.state_hash {
            return Err(ApplyError::StateHashMismatch {
                expected,
                got: self.state_hash.clone(),
            });
        }

        let pubkey_bytes = hex::decode(&self.signer_public_key)
            .map_err(|e| ApplyError::InvalidSignature(format!("bad pubkey hex: {e}")))?;
        let pubkey = MlDsaPublicKey::from_bytes(&pubkey_bytes)
            .map_err(|e| ApplyError::InvalidSignature(format!("bad pubkey: {e:?}")))?;

        let derived = hex::encode(ant_quic::derive_peer_id_from_public_key(&pubkey).0);
        if derived != self.committed_by {
            return Err(ApplyError::InvalidSignature(format!(
                "committed_by {} does not match signer_public_key-derived {}",
                self.committed_by, derived
            )));
        }

        let sig_bytes = hex::decode(&self.signature)
            .map_err(|e| ApplyError::InvalidSignature(format!("bad sig hex: {e}")))?;
        let sig = MlDsaSignature::from_bytes(&sig_bytes)
            .map_err(|e| ApplyError::InvalidSignature(format!("bad sig: {e:?}")))?;
        verify_with_ml_dsa(&pubkey, &self.signable_bytes(), &sig)
            .map_err(|e| ApplyError::InvalidSignature(format!("verify failed: {e:?}")))?;
        Ok(())
    }
}

/// Domain separator of the signature that binds a `JoinRequestRejected`
/// link to the join request that it rejects (#1623).
pub const JOIN_REQUEST_REJECT_DOMAIN: &[u8] = b"x0x.group.join-request-reject.v1";

/// #1623: the bytes that the signer of a reject commit signs to name the
/// rejected request. A commit covers no join request: the state hash and
/// the roster root do not change with a request's status. So this second
/// signature, by the same key, binds the commit (`group_id`, `revision`,
/// `state_hash`) to one `request_id` and its requester.
///
/// The commit's signed bytes are not changed, so a peer that does not know
/// this binding still verifies the commit.
#[must_use]
pub fn join_request_reject_signable_bytes(
    commit: &GroupStateCommit,
    request_id: &str,
    requester_agent_id: &str,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(JOIN_REQUEST_REJECT_DOMAIN);
    push_len_prefixed(&mut buf, commit.group_id.as_bytes());
    buf.extend_from_slice(&commit.revision.to_le_bytes());
    push_len_prefixed(&mut buf, commit.state_hash.as_bytes());
    push_len_prefixed(&mut buf, request_id.as_bytes());
    push_len_prefixed(&mut buf, requester_agent_id.as_bytes());
    buf
}

/// #1623: sign [`join_request_reject_signable_bytes`] with the key that
/// signed `commit`. Returns the hex ML-DSA-65 signature.
///
/// # Errors
///
/// `keypair` is not the commit's signer, or the signature fails.
pub fn sign_join_request_reject(
    commit: &GroupStateCommit,
    request_id: &str,
    requester_agent_id: &str,
    keypair: &AgentKeypair,
) -> Result<String, ApplyError> {
    if hex::encode(keypair.public_key().as_bytes()) != commit.signer_public_key {
        return Err(ApplyError::InvalidSignature(
            "the reject binding signer is not the commit signer".to_string(),
        ));
    }
    let bytes = join_request_reject_signable_bytes(commit, request_id, requester_agent_id);
    let sig = sign_with_ml_dsa(keypair.secret_key(), &bytes)
        .map_err(|e| ApplyError::InvalidSignature(format!("{e:?}")))?;
    Ok(hex::encode(sig.as_bytes()))
}

/// #1623: verify that `binding` is the signature of the commit's signer
/// over [`join_request_reject_signable_bytes`] for this request. The key is
/// `commit.signer_public_key`; [`GroupStateCommit::verify_structure`] binds
/// that key to `committed_by` and to the commit, and the caller's apply
/// runs it.
///
/// # Errors
///
/// The binding does not decode, or does not verify for this commit,
/// `request_id` and `requester_agent_id`.
pub fn verify_join_request_reject(
    commit: &GroupStateCommit,
    request_id: &str,
    requester_agent_id: &str,
    binding: &str,
) -> Result<(), ApplyError> {
    let pubkey_bytes = hex::decode(&commit.signer_public_key)
        .map_err(|e| ApplyError::InvalidSignature(format!("bad pubkey hex: {e}")))?;
    let pubkey = MlDsaPublicKey::from_bytes(&pubkey_bytes)
        .map_err(|e| ApplyError::InvalidSignature(format!("bad pubkey: {e:?}")))?;
    let sig_bytes = hex::decode(binding)
        .map_err(|e| ApplyError::InvalidSignature(format!("bad binding hex: {e}")))?;
    let sig = MlDsaSignature::from_bytes(&sig_bytes)
        .map_err(|e| ApplyError::InvalidSignature(format!("bad binding: {e:?}")))?;
    let bytes = join_request_reject_signable_bytes(commit, request_id, requester_agent_id);
    verify_with_ml_dsa(&pubkey, &bytes, &sig)
        .map_err(|e| ApplyError::InvalidSignature(format!("binding verify failed: {e:?}")))
}

/// Errors produced during apply-side validation.
///
/// These must be at least as strict as endpoint-time checks — events
/// arriving via gossip are re-validated against the local view.
#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum ApplyError {
    /// The revision is lower than or equal to what we already have.
    #[error("stale revision: got {got}, have {have}")]
    StaleRevision { got: u64, have: u64 },

    /// The event's `prev_state_hash` does not match our current `state_hash`.
    #[error("prev_state_hash mismatch: expected {expected:?}, got {got:?}")]
    PrevHashMismatch {
        expected: Option<String>,
        got: Option<String>,
    },

    /// The signer is not authorised for this action at the current view.
    #[error("unauthorised signer {signer} for action {action}")]
    Unauthorized {
        signer: String,
        action: &'static str,
    },

    /// The signature or signer-key binding is invalid.
    #[error("invalid signature: {0}")]
    InvalidSignature(String),

    /// A structural invariant was violated (e.g. zero active admins, duplicate).
    #[error("invariant violation: {0}")]
    Invariant(String),

    /// The group has been withdrawn; no further live-state actions apply.
    #[error("group is withdrawn")]
    Withdrawn,

    /// The action targets an entity that does not exist.
    #[error("missing target: {0}")]
    MissingTarget(String),

    /// The claimed `state_hash` does not equal the recomputed value.
    #[error("state hash mismatch: expected {expected}, got {got}")]
    StateHashMismatch { expected: String, got: String },

    /// #458: an adopted commit's signed roster root does not equal the
    /// locally reconstructed roster root (joiner fast-forward failed).
    #[error("roster root mismatch: expected {expected}, got {got}")]
    RosterRootMismatch { expected: String, got: String },

    /// The event's `group_id` does not match the target group.
    #[error("group_id mismatch: got {got}, expected {expected}")]
    GroupIdMismatch { expected: String, got: String },

    /// ADR-0038: the group's admission axis is `OwnerCertified`, so sealing
    /// requires certificate evidence (`seal_commit_with_owner_certs`). A
    /// blind seal is refused rather than committing an unverified roster.
    #[error("owner-certified group {group_id} requires certificate evidence to seal (ADR-0038)")]
    OwnerCertifiedEvidenceRequired { group_id: String },

    /// ADR-0038 (review B3): an ordinary seal found OwnerCertified members
    /// failing re-verification. Ordinary seals MUST NOT silently prune —
    /// the roster change would not be representable to receivers by their
    /// own event and the GSS secret/TreeKEM leaves would not rotate. Route
    /// through the explicit eviction+rekey path (`POST /groups/:id/state/
    /// seal`, admin remove) which performs one atomic, event-representable
    /// transition per evicted member.
    #[error(
        "owner-certified group {group_id} requires explicit eviction+rekey for members {members:?} (ADR-0038)"
    )]
    OwnerCertifiedEvictionRequired {
        group_id: String,
        members: Vec<String>,
    },

    /// ADR-0038 round-4: members are inside the OwnerCertified grace
    /// window (evidence missing or a replacement fetch in flight), or
    /// seats whose committed certificate digest never hydrated to bytes
    /// (#908/R17: listed here too, so the operator sees WHO is pending —
    /// the seal has published a group-scoped fetch for them that may still
    /// hydrate the seat). Seals that require a clean roster refuse; retry after the
    /// announce/blob fetch converges, or use the explicit eviction path
    /// once the window expires.
    #[error(
        "owner-certified group {group_id} has members pending certificate resolution: {members:?} (retry after fetch convergence)"
    )]
    OwnerCertMemberPending {
        group_id: String,
        members: Vec<String>,
    },
}

impl From<x0x_identity::RiderSignError> for ApplyError {
    fn from(err: x0x_identity::RiderSignError) -> Self {
        match err {
            x0x_identity::RiderSignError::InvalidSignature(msg) => Self::InvalidSignature(msg),
        }
    }
}

/// Classification of a privileged action, for authorisation checks.
///
/// Each variant names the minimum role required. These are checked at
/// apply-time against the signer's current effective role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionKind {
    /// Admin or higher: privileged group control-plane changes. Legacy Owner
    /// entries also satisfy this through [`GroupRole::at_least`].
    AdminOrHigher,
    /// Active-member self-action (e.g. leave group).
    MemberSelf,
    /// Non-member or pending-requester action (e.g. create/cancel join request).
    NonMemberRequest,
}

impl ActionKind {
    /// Human-readable name for error reporting.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::AdminOrHigher => "admin-or-higher",
            Self::MemberSelf => "member-self",
            Self::NonMemberRequest => "non-member-request",
        }
    }
}

/// Enforce the ADR-0016 last-admin invariant over a proposed post-mutation
/// roster: a live (non-withdrawn) group state must always contain at least
/// one **active** member of rank ≥ Admin. Legacy `Owner` entries count as
/// Admin (`Owner` rank 4 > `Admin` rank 3, via [`GroupRole::at_least`]).
/// Withdrawn (group-ending) state is exempt — it is the last admin's exit
/// valve.
///
/// The commit object carries only `roster_root` (a hash of the post-mutation
/// roster), so the invariant must be evaluated over the proposed roster
/// computed by the applier. This one helper is the shared check for every
/// delivery path: commit authoring (`GroupInfo::seal_commit`) and apply-side
/// validation (`GroupInfo::finalize_applied_commit`, reached from both the
/// daemon gossip-apply pipeline and `GroupInfo::apply_commit`).
pub fn enforce_last_admin_invariant(
    proposed_members: &BTreeMap<String, GroupMember>,
    withdrawn: bool,
) -> Result<(), ApplyError> {
    if withdrawn {
        return Ok(());
    }
    let has_active_admin = proposed_members.iter().any(|(key, m)| {
        m.is_active()
            && m.role.at_least(GroupRole::Admin)
            && super::resolve_member_key_in(proposed_members, key) == Some(key.as_str())
    });
    if has_active_admin {
        Ok(())
    } else {
        Err(ApplyError::Invariant(
            "post-mutation state would leave a live group with zero active admins".to_string(),
        ))
    }
}

fn active_signer_role(
    members_v2: &BTreeMap<String, GroupMember>,
    signer_hex: &str,
) -> Option<GroupRole> {
    super::resolve_member_key_in(members_v2, signer_hex)
        .and_then(|key| members_v2.get(key))
        .filter(|m| m.is_active())
        .map(|m| m.role)
}

#[must_use]
pub(crate) fn active_signer_is_admin_or_higher(
    members_v2: &BTreeMap<String, GroupMember>,
    signer_hex: &str,
) -> bool {
    active_signer_role(members_v2, signer_hex).is_some_and(|role| role.at_least(GroupRole::Admin))
}

fn validate_live_to_withdrawn_authority(
    current_withdrawn: bool,
    commit: &GroupStateCommit,
    signer_role: Option<GroupRole>,
    signer_is_sole_member: bool,
    action_kind: ActionKind,
    allow_live_withdrawal: bool,
) -> Result<(), ApplyError> {
    if current_withdrawn || !commit.withdrawn {
        return Ok(());
    }

    if !allow_live_withdrawal {
        return Err(ApplyError::Invariant(
            "live withdrawal commit requires explicit terminal validation".to_string(),
        ));
    }

    // A non-member request is never withdrawal authority: a Pending sole
    // member-in-being would otherwise pass the sole-member rule below.
    if action_kind == ActionKind::NonMemberRequest {
        return Err(ApplyError::Unauthorized {
            signer: commit.committed_by.clone(),
            action: ActionKind::NonMemberRequest.name(),
        });
    }

    if signer_is_sole_member {
        return Ok(());
    }

    if action_kind == ActionKind::AdminOrHigher
        && signer_role.is_some_and(|role| role.at_least(GroupRole::Admin))
    {
        return Ok(());
    }

    Err(ApplyError::Unauthorized {
        signer: commit.committed_by.clone(),
        action: ActionKind::AdminOrHigher.name(),
    })
}

/// Input to [`validate_apply`].
///
/// Receivers recompute the hash of the committed payload and verify:
/// - the signed event chains from the current state,
/// - the signer is authorised,
/// - the advertised `new_state_hash` matches the recomputed result.
#[derive(Debug, Clone)]
pub struct ApplyContext<'a> {
    pub current_state_hash: &'a str,
    pub current_revision: u64,
    pub current_withdrawn: bool,
    /// Map used to look up the signer's current role (active-only).
    pub members_v2: &'a BTreeMap<String, GroupMember>,
    /// #1578 rc11 (Claude blocking 1, audit): agents whose only roster
    /// row is the local join's key-only marker
    /// (`GroupInfo::join_seat_key_marker_only`). The authority check
    /// counts them as absent — exactly main's roster, where the joiner
    /// holds no row before its `MemberAdded` lands — so a
    /// pre-admission joiner is never the sole member-in-being and can
    /// not authorize a terminal withdrawal. Empty when the caller
    /// holds no marker rows.
    pub join_seat_marker_agents: BTreeSet<String>,
    pub group_id: &'a str,
}

fn validate_apply_with_terminal_mode(
    ctx: &ApplyContext<'_>,
    commit: &GroupStateCommit,
    action_kind: ActionKind,
    allow_live_withdrawal: bool,
) -> Result<(), ApplyError> {
    if commit.group_id != ctx.group_id {
        return Err(ApplyError::GroupIdMismatch {
            expected: ctx.group_id.to_string(),
            got: commit.group_id.clone(),
        });
    }

    commit.verify_structure()?;

    if commit.revision <= ctx.current_revision {
        return Err(ApplyError::StaleRevision {
            got: commit.revision,
            have: ctx.current_revision,
        });
    }

    let expected_prev = Some(ctx.current_state_hash.to_string());
    if commit.prev_state_hash != expected_prev {
        return Err(ApplyError::PrevHashMismatch {
            expected: expected_prev,
            got: commit.prev_state_hash.clone(),
        });
    }

    // Checked after the previous hash: an honest commit from further ahead
    // must stay a `PrevHashMismatch`, which gap adoption and fork evidence
    // key on. A jump that names our own head as its parent is malformed.
    if ctx.current_revision.checked_add(1) != Some(commit.revision) {
        return Err(ApplyError::Invariant(format!(
            "revision {} is not the successor of {}",
            commit.revision, ctx.current_revision
        )));
    }

    if ctx.current_withdrawn && !commit.withdrawn {
        return Err(ApplyError::Withdrawn);
    }

    let signer_role = active_signer_role(ctx.members_v2, &commit.committed_by);
    let signer_is_sole_member = super::sole_member_in_being_excluding_join_markers(
        ctx.members_v2,
        &commit.committed_by,
        &ctx.join_seat_marker_agents,
    );

    validate_live_to_withdrawn_authority(
        ctx.current_withdrawn,
        commit,
        signer_role,
        signer_is_sole_member,
        action_kind,
        allow_live_withdrawal,
    )?;

    let authorized = match action_kind {
        ActionKind::AdminOrHigher => {
            signer_role
                .map(|r| r.at_least(GroupRole::Admin))
                .unwrap_or(false)
                || (allow_live_withdrawal && commit.withdrawn && signer_is_sole_member)
        }
        ActionKind::MemberSelf => signer_role.is_some(),
        ActionKind::NonMemberRequest => signer_role.is_none(),
    };
    if !authorized {
        return Err(ApplyError::Unauthorized {
            signer: commit.committed_by.clone(),
            action: action_kind.name(),
        });
    }

    Ok(())
}

/// Validate a signed non-terminal commit against the local view **before**
/// mutating any state. Returns `Ok(())` if the caller should proceed to mutate;
/// returns `Err` to reject (stale, chain break, unauthorized, bad signature, …).
///
/// This default validator intentionally rejects live → withdrawn commits. Use
/// [`validate_apply_terminal`] only when the caller is applying an explicit
/// terminal event (currently `GroupDeleted`) and will perform terminal
/// finalization/key wiping as one atomic act.
///
/// This function is **read-only** with respect to `GroupInfo`. It enforces
/// all the checks required by `docs/design/named-groups-full-model.md`
/// §"Apply-side validation".
pub fn validate_apply(
    ctx: &ApplyContext<'_>,
    commit: &GroupStateCommit,
    action_kind: ActionKind,
) -> Result<(), ApplyError> {
    validate_apply_with_terminal_mode(ctx, commit, action_kind, false)
}

/// Validate a signed commit carried by an explicit terminal metadata event.
///
/// This is the only validation entry point that permits a live → withdrawn
/// transition, and it rejects non-withdrawn commits outright. The commit signer
/// must still satisfy `AdminOrHigher` authority; the explicit context only
/// distinguishes a real terminal `GroupDeleted` path from an arbitrary raw
/// caller or non-terminal metadata event carrying `withdrawn = true`.
pub fn validate_apply_terminal(
    ctx: &ApplyContext<'_>,
    commit: &GroupStateCommit,
    action_kind: ActionKind,
) -> Result<(), ApplyError> {
    if !commit.withdrawn {
        return Err(ApplyError::Invariant(
            "terminal validation requires withdrawn commit".to_string(),
        ));
    }
    validate_apply_with_terminal_mode(ctx, commit, action_kind, true)
}

/// The known-good base a served alternate chain must fold from — the
/// observing node's own retained head (joiner adoption) or a retained
/// ancestor (fork classification). Every field is borrowed: the walk is
/// a PURE function over the base, the served [`RetainedCommit`] links,
/// and the terminal commit.
#[derive(Debug, Clone, Copy)]
pub struct AlternateChainBase<'a> {
    /// The group's stable id (`GroupGenesis::group_id`).
    pub group_id: &'a str,
    /// The base's revision (the observing node's `state_revision`).
    pub base_revision: u64,
    /// The base's signed `state_hash` — the anchor every link must chain
    /// from.
    pub base_state_hash: &'a str,
    /// The base's roster projection (what the first link's committer is
    /// authorised against).
    pub roster: &'a BTreeMap<String, RosterMemberSnapshot>,
    /// The base's sealed public metadata.
    pub meta: &'a GroupPublicMeta,
    /// `compute_policy_hash` over the base's policy — a policy change
    /// inside the gap is unreconstructable and must refuse.
    pub policy_hash: &'a str,
}

/// The reconstructed head a fully validated alternate chain reaches:
/// the folded roster projection, the folded metadata, and the terminal
/// chain position (revision + state hash) the terminal commit was
/// verified to chain from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlternateChainHead {
    /// The roster projection after folding every served link.
    pub roster: BTreeMap<String, RosterMemberSnapshot>,
    /// The sealed metadata after folding every served link.
    pub meta: GroupPublicMeta,
    /// The reconstruction head's `state_hash` (the terminal's
    /// `prev_state_hash`).
    pub state_hash: String,
    /// The reconstruction head's revision (the terminal's revision − 1).
    pub revision: u64,
}

fn active_admin_in_projection(roster: &BTreeMap<String, RosterMemberSnapshot>, who: &str) -> bool {
    roster.get(who).is_some_and(|snap| {
        snap.state == GroupMemberState::Active && snap.role.at_least(GroupRole::Admin)
    })
}

fn projection_last_admin_invariant(
    projection: &BTreeMap<String, RosterMemberSnapshot>,
    withdrawn: bool,
) -> Result<(), String> {
    let mut members = BTreeMap::new();
    for (id, snap) in projection {
        let mut member = GroupMember::new_member(id.clone(), None, None, 0);
        member.role = snap.role;
        member.state = snap.state;
        members.insert(id.clone(), member);
    }
    enforce_last_admin_invariant(&members, withdrawn).map_err(|e| e.to_string())
}

/// ADR-0064 Decision §2 / #458 r4: validate a served chain of retained
/// commits link-by-link from a known-good base, then the terminal
/// commit's chaining and committer authority against the
/// reconstruction. This is the ANCESTOR WALK — extracted verbatim from
/// the joiner adoption path (`try_adopt_member_added_across_gap`) so the
/// full-member fork classifier (slice 4) reuses the IDENTICAL rules:
///
/// - per link: consecutive revision from the base, prev-hash linkage
///   anchored at the base's signed `state_hash`, signature + group
///   binding (`verify_structure`), roster snapshot re-deriving the
///   link's signed `roster_root`, sealed metadata re-deriving the signed
///   meta hash, policy hash equal to the base's, committer an ACTIVE
///   ADMIN in the RECONSTRUCTED predecessor roster (never the base and
///   never the link's self-asserted view), and the folded roster
///   satisfying the last-admin invariant;
/// - terminal: chains from the reconstruction head, not withdrawn,
///   group-bound, policy- and meta-consistent with the reconstruction,
///   and committed by an active admin in the reconstructed predecessor
///   roster.
///
/// PURE — no tracing, no diagnostics, no state mutation. The caller owns
/// the owner-anchor question (tier-1 head attestation / owner mandate),
/// which is orthogonal to per-link authority: the walk can fully
/// validate a chain served by an admin who was already removed on the
/// canonical branch, which is exactly why ADR-0064 refuses to decide
/// eviction on the walk alone.
///
/// Returns the reconstruction on success; on failure the exact refusal
/// reason string (the adoption path logs it verbatim).
pub fn validate_alternate_chain(
    base: &AlternateChainBase<'_>,
    chain: &[RetainedCommit],
    terminal: &GroupStateCommit,
) -> Result<AlternateChainHead, &'static str> {
    let mut roster = base.roster.clone();
    let mut meta = base.meta.clone();
    let mut previous_hash = base.base_state_hash.to_string();
    let mut previous_revision = base.base_revision;
    let mut chain_withdrawn = false;
    for link in chain {
        if chain_withdrawn {
            return Err("link follows a withdrawn (terminal) link in the chain");
        }
        if link.commit.withdrawn {
            chain_withdrawn = true;
        }
        let commit_link = &link.commit;
        if previous_revision.checked_add(1) != Some(commit_link.revision) {
            return Err("chain is not consecutive from the stub revision");
        }
        if commit_link.prev_state_hash.as_deref() != Some(previous_hash.as_str()) {
            return Err("chain prev_state_hash linkage broken (stale or forked chain)");
        }
        if commit_link.group_id != base.group_id || commit_link.verify_structure().is_err() {
            return Err("chain commit signature/group binding invalid");
        }
        // A snapshot is trusted only by re-deriving the signed root.
        if roster_root_of_projection(&link.roster) != commit_link.roster_root {
            return Err("link roster snapshot does not re-derive its signed roster_root");
        }
        let Some(link_meta) = link.meta.clone() else {
            return Err("link predates sealed-meta retention (unreconstructable)");
        };
        if compute_public_meta_hash(&link_meta) != commit_link.public_meta_hash {
            return Err("link sealed metadata does not re-derive its signed meta hash");
        }
        if commit_link.policy_hash != base.policy_hash {
            return Err("policy changed inside the gap (unreconstructable without the event)");
        }
        // ADR 0110 §4: a self-rebind link changes only the seat's own
        // certificate digest. It is never an owner anchor.
        let self_rebind = compute_public_meta_hash(&meta) == commit_link.public_meta_hash
            && super::cert_rebind::is_self_rebind_link(
                &roster,
                &link.roster,
                &commit_link.committed_by,
            );
        if !self_rebind && !active_admin_in_projection(&roster, &commit_link.committed_by) {
            return Err(
                "link committer is not an active admin in the RECONSTRUCTED predecessor roster",
            );
        }
        // A commit carries no action kind, so a role change inside a link is
        // not told apart here; the caller anchors the chain.
        if projection_last_admin_invariant(&link.roster, link.commit.withdrawn).is_err() {
            return Err("link folds to a roster that violates the last-admin invariant");
        }
        roster = link.roster.clone();
        meta = link_meta;
        previous_hash = commit_link.state_hash.clone();
        previous_revision = commit_link.revision;
    }

    if previous_revision.checked_add(1) != Some(terminal.revision)
        || terminal.prev_state_hash.as_deref() != Some(previous_hash.as_str())
    {
        return Err("terminal commit does not chain from the reconstructed head");
    }
    if chain_withdrawn || terminal.withdrawn {
        return Err("chain or terminal is withdrawn (terminal group state)");
    }
    if terminal.group_id != base.group_id {
        return Err("terminal commit group binding invalid");
    }
    if terminal.policy_hash != base.policy_hash {
        return Err("terminal commit changes policy (unreconstructable)");
    }
    if terminal.public_meta_hash != compute_public_meta_hash(&meta) {
        return Err("terminal meta hash does not match the reconstruction");
    }
    if !active_admin_in_projection(&roster, &terminal.committed_by) {
        return Err(
            "terminal committer is not an active admin in the reconstructed predecessor roster",
        );
    }
    Ok(AlternateChainHead {
        roster,
        meta,
        state_hash: previous_hash,
        revision: previous_revision,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::groups::member::GroupMember;
    use crate::groups::policy::GroupPolicyPreset;

    fn make_owner(hex_id: &str) -> GroupMember {
        GroupMember::new_owner(hex_id.to_string(), Some("Owner".into()), 1_000)
    }

    fn make_member(hex_id: &str, role: GroupRole) -> GroupMember {
        let mut m = GroupMember::new_member(hex_id.to_string(), None, None, 2_000);
        m.role = role;
        m
    }

    fn make_banned(hex_id: &str) -> GroupMember {
        let mut m = make_member(hex_id, GroupRole::Member);
        m.state = GroupMemberState::Banned;
        m
    }

    fn make_removed(hex_id: &str) -> GroupMember {
        let mut m = make_member(hex_id, GroupRole::Member);
        m.state = GroupMemberState::Removed;
        m
    }

    #[test]
    fn last_admin_demote_sole_admin_rejected() {
        let mut m = BTreeMap::new();
        let mut admin = make_member(&"aa".repeat(32), GroupRole::Admin);
        admin.role = GroupRole::Member;
        m.insert("aa".repeat(32), admin);
        m.insert(
            "bb".repeat(32),
            make_member(&"bb".repeat(32), GroupRole::Member),
        );
        let err = enforce_last_admin_invariant(&m, false).unwrap_err();
        assert!(matches!(err, ApplyError::Invariant(_)));
    }

    #[test]
    fn last_admin_remove_sole_admin_rejected() {
        let mut m = BTreeMap::new();
        let mut admin = make_member(&"aa".repeat(32), GroupRole::Admin);
        admin.state = GroupMemberState::Removed;
        m.insert("aa".repeat(32), admin);
        m.insert(
            "bb".repeat(32),
            make_member(&"bb".repeat(32), GroupRole::Member),
        );
        let err = enforce_last_admin_invariant(&m, false).unwrap_err();
        assert!(matches!(err, ApplyError::Invariant(_)));
    }

    #[test]
    fn last_admin_ban_sole_admin_rejected() {
        let mut m = BTreeMap::new();
        let mut admin = make_member(&"aa".repeat(32), GroupRole::Admin);
        admin.state = GroupMemberState::Banned;
        m.insert("aa".repeat(32), admin);
        m.insert(
            "bb".repeat(32),
            make_member(&"bb".repeat(32), GroupRole::Member),
        );
        let err = enforce_last_admin_invariant(&m, false).unwrap_err();
        assert!(matches!(err, ApplyError::Invariant(_)));
    }

    #[test]
    fn last_admin_withdrawal_exempt() {
        let mut m = BTreeMap::new();
        let mut admin = make_member(&"aa".repeat(32), GroupRole::Admin);
        admin.state = GroupMemberState::Removed;
        m.insert("aa".repeat(32), admin);
        enforce_last_admin_invariant(&m, true).unwrap();
        enforce_last_admin_invariant(&BTreeMap::new(), true).unwrap();
    }

    #[test]
    fn last_admin_owner_self_demote_to_admin_accepted() {
        let mut m = BTreeMap::new();
        m.insert(
            "aa".repeat(32),
            make_member(&"aa".repeat(32), GroupRole::Admin),
        );
        enforce_last_admin_invariant(&m, false).unwrap();
    }

    #[test]
    fn last_admin_owner_demote_to_member_rejected() {
        let mut m = BTreeMap::new();
        m.insert(
            "aa".repeat(32),
            make_member(&"aa".repeat(32), GroupRole::Member),
        );
        let err = enforce_last_admin_invariant(&m, false).unwrap_err();
        assert!(matches!(err, ApplyError::Invariant(_)));
    }

    #[test]
    fn last_admin_legacy_owner_counts_as_admin() {
        let mut m = BTreeMap::new();
        m.insert("aa".repeat(32), make_owner(&"aa".repeat(32)));
        m.insert(
            "bb".repeat(32),
            make_member(&"bb".repeat(32), GroupRole::Member),
        );
        let mut banned_admin = make_member(&"cc".repeat(32), GroupRole::Admin);
        banned_admin.state = GroupMemberState::Banned;
        m.insert("cc".repeat(32), banned_admin);
        enforce_last_admin_invariant(&m, false).unwrap();
    }

    #[test]
    fn group_id_is_stable_across_renames() {
        let g = GroupGenesis::new("aa".repeat(32), 1_000);
        let reconstructed =
            GroupGenesis::derive_group_id(&g.creator_agent_id, g.created_at, &g.creation_nonce);
        assert_eq!(g.group_id, reconstructed);
        let g2 = GroupGenesis::new("aa".repeat(32), 1_000);
        assert_ne!(g.group_id, g2.group_id);
    }

    #[test]
    fn roster_projection_rederives_roster_root() {
        let mut m = BTreeMap::new();
        m.insert("aa".repeat(32), make_owner(&"aa".repeat(32)));
        m.insert(
            "bb".repeat(32),
            make_member(&"bb".repeat(32), GroupRole::Admin),
        );
        m.insert("cc".repeat(32), make_banned(&"cc".repeat(32)));
        m.insert("dd".repeat(32), make_removed(&"dd".repeat(32)));

        let projection = roster_projection(&m);
        assert!(
            projection.contains_key(&"cc".repeat(32)),
            "banned members are part of the root and must be projected"
        );
        assert!(
            !projection.contains_key(&"dd".repeat(32)),
            "removed members are excluded from the root and the projection"
        );
        assert_eq!(
            roster_root_of_projection(&projection),
            compute_roster_root(&m),
            "projection must re-derive the live roster root"
        );
    }

    #[test]
    fn retained_commit_capture_is_self_consistent() {
        let mut m = BTreeMap::new();
        m.insert("aa".repeat(32), make_owner(&"aa".repeat(32)));
        m.insert(
            "bb".repeat(32),
            make_member(&"bb".repeat(32), GroupRole::Member),
        );

        let kp = AgentKeypair::generate().unwrap();
        let commit = GroupStateCommit::sign(
            "gid".into(),
            1,
            Some("prev".into()),
            compute_roster_root(&m),
            compute_policy_hash(&GroupPolicy::default()),
            compute_public_meta_hash(&GroupPublicMeta::default()),
            None,
            false,
            5_000,
            &kp,
        )
        .unwrap();

        let retained = RetainedCommit::capture(
            commit,
            &m,
            crate::groups::state_commit::GroupPublicMeta::default(),
        );
        assert!(
            retained.roster_root_consistent(),
            "captured projection must re-derive the commit's signed roster_root"
        );

        let mut tampered = retained.clone();
        tampered.roster.get_mut(&"bb".repeat(32)).unwrap().role = GroupRole::Admin;
        assert!(
            !tampered.roster_root_consistent(),
            "a mutated projection must no longer match the signed root"
        );
    }

    #[test]
    fn roster_root_excludes_removed_and_pending() {
        let mut m = BTreeMap::new();
        m.insert("aa".repeat(32), make_owner(&"aa".repeat(32)));
        m.insert(
            "bb".repeat(32),
            make_member(&"bb".repeat(32), GroupRole::Member),
        );
        m.insert("cc".repeat(32), make_removed(&"cc".repeat(32)));
        let mut p = BTreeMap::new();
        p.insert("dd".repeat(32), {
            let mut x = make_member(&"dd".repeat(32), GroupRole::Member);
            x.state = GroupMemberState::Pending;
            x
        });
        p.insert("aa".repeat(32), make_owner(&"aa".repeat(32)));
        p.insert(
            "bb".repeat(32),
            make_member(&"bb".repeat(32), GroupRole::Member),
        );
        assert_eq!(compute_roster_root(&m), compute_roster_root(&p));
    }

    #[test]
    fn roster_root_covers_ban_state() {
        let mut active = BTreeMap::new();
        active.insert("aa".repeat(32), make_owner(&"aa".repeat(32)));
        active.insert(
            "bb".repeat(32),
            make_member(&"bb".repeat(32), GroupRole::Member),
        );

        let mut banned = active.clone();
        banned.insert("bb".repeat(32), make_banned(&"bb".repeat(32)));

        assert_ne!(compute_roster_root(&active), compute_roster_root(&banned));
    }

    #[test]
    fn roster_root_covers_role_change() {
        let mut a = BTreeMap::new();
        a.insert("aa".repeat(32), make_owner(&"aa".repeat(32)));
        a.insert(
            "bb".repeat(32),
            make_member(&"bb".repeat(32), GroupRole::Member),
        );

        let mut b = a.clone();
        b.insert(
            "bb".repeat(32),
            make_member(&"bb".repeat(32), GroupRole::Admin),
        );

        assert_ne!(compute_roster_root(&a), compute_roster_root(&b));
    }

    #[test]
    fn policy_hash_changes_with_policy() {
        let p1 = GroupPolicyPreset::PrivateSecure.to_policy();
        let p2 = GroupPolicyPreset::PublicRequestSecure.to_policy();
        assert_ne!(compute_policy_hash(&p1), compute_policy_hash(&p2));
    }

    #[test]
    fn public_meta_hash_stable_across_tag_reorder() {
        let a = GroupPublicMeta {
            name: "N".into(),
            description: "D".into(),
            tags: vec!["ai".into(), "rust".into()],
            avatar_url: None,
            banner_url: None,
            home_digest: None,
        };
        let b = GroupPublicMeta {
            name: "N".into(),
            description: "D".into(),
            tags: vec!["rust".into(), "ai".into()],
            avatar_url: None,
            banner_url: None,
            home_digest: None,
        };
        assert_eq!(compute_public_meta_hash(&a), compute_public_meta_hash(&b));
    }

    #[test]
    fn public_meta_hash_dedups_tags() {
        let a = GroupPublicMeta {
            name: "N".into(),
            description: "".into(),
            tags: vec!["ai".into()],
            ..Default::default()
        };
        let b = GroupPublicMeta {
            name: "N".into(),
            description: "".into(),
            tags: vec!["ai".into(), "ai".into()],
            ..Default::default()
        };
        assert_eq!(compute_public_meta_hash(&a), compute_public_meta_hash(&b));
    }

    #[test]
    fn state_hash_deterministic() {
        let h1 = compute_state_hash(
            "g1",
            1,
            Some("prev"),
            "roster",
            "policy",
            "meta",
            Some("epoch:3"),
            false,
        );
        let h2 = compute_state_hash(
            "g1",
            1,
            Some("prev"),
            "roster",
            "policy",
            "meta",
            Some("epoch:3"),
            false,
        );
        assert_eq!(h1, h2);
    }

    #[test]
    fn state_hash_sensitive_to_every_component() {
        let base = || {
            compute_state_hash(
                "g1",
                1,
                Some("prev"),
                "roster",
                "policy",
                "meta",
                Some("epoch:3"),
                false,
            )
        };
        assert_ne!(
            base(),
            compute_state_hash(
                "g2",
                1,
                Some("prev"),
                "roster",
                "policy",
                "meta",
                Some("epoch:3"),
                false
            )
        );
        assert_ne!(
            base(),
            compute_state_hash(
                "g1",
                2,
                Some("prev"),
                "roster",
                "policy",
                "meta",
                Some("epoch:3"),
                false
            )
        );
        assert_ne!(
            base(),
            compute_state_hash(
                "g1",
                1,
                Some("other"),
                "roster",
                "policy",
                "meta",
                Some("epoch:3"),
                false
            )
        );
        assert_ne!(
            base(),
            compute_state_hash(
                "g1",
                1,
                Some("prev"),
                "XX",
                "policy",
                "meta",
                Some("epoch:3"),
                false
            )
        );
        assert_ne!(
            base(),
            compute_state_hash(
                "g1",
                1,
                Some("prev"),
                "roster",
                "XX",
                "meta",
                Some("epoch:3"),
                false
            )
        );
        assert_ne!(
            base(),
            compute_state_hash(
                "g1",
                1,
                Some("prev"),
                "roster",
                "policy",
                "XX",
                Some("epoch:3"),
                false
            )
        );
        assert_ne!(
            base(),
            compute_state_hash(
                "g1",
                1,
                Some("prev"),
                "roster",
                "policy",
                "meta",
                Some("epoch:4"),
                false
            )
        );
        assert_ne!(
            base(),
            compute_state_hash(
                "g1",
                1,
                Some("prev"),
                "roster",
                "policy",
                "meta",
                Some("epoch:3"),
                true
            )
        );
    }

    #[test]
    fn commit_sign_and_verify_roundtrip() {
        let kp = AgentKeypair::generate().unwrap();
        let commit = GroupStateCommit::sign(
            "g1".into(),
            1,
            None,
            "roster".into(),
            "policy".into(),
            "meta".into(),
            Some("epoch:0".into()),
            false,
            12_345,
            &kp,
        )
        .unwrap();
        commit.verify_structure().unwrap();
    }

    #[test]
    fn commit_signature_tampering_detected() {
        let kp = AgentKeypair::generate().unwrap();
        let mut commit = GroupStateCommit::sign(
            "g1".into(),
            1,
            None,
            "roster".into(),
            "policy".into(),
            "meta".into(),
            None,
            false,
            12_345,
            &kp,
        )
        .unwrap();
        commit.state_hash = "deadbeef".into();
        assert!(matches!(
            commit.verify_structure(),
            Err(ApplyError::StateHashMismatch { .. })
        ));
    }

    #[test]
    fn commit_committed_by_must_match_pubkey() {
        let kp = AgentKeypair::generate().unwrap();
        let mut commit = GroupStateCommit::sign(
            "g1".into(),
            1,
            None,
            "roster".into(),
            "policy".into(),
            "meta".into(),
            None,
            false,
            12_345,
            &kp,
        )
        .unwrap();
        commit.committed_by = "aa".repeat(32);
        assert!(matches!(
            commit.verify_structure(),
            Err(ApplyError::InvalidSignature(_))
        ));
    }

    #[test]
    fn validate_apply_rejects_stale_revision() {
        let owner_hex = "aa".repeat(32);
        let kp = AgentKeypair::generate().unwrap();
        let signer_hex = hex::encode(kp.agent_id().as_bytes());
        let mut members = BTreeMap::new();
        members.insert(signer_hex.clone(), make_owner(&signer_hex));

        let commit = GroupStateCommit::sign(
            "g1".into(),
            1,
            Some("old".into()),
            "r".into(),
            "p".into(),
            "m".into(),
            None,
            false,
            0,
            &kp,
        )
        .unwrap();

        let ctx = ApplyContext {
            current_state_hash: "current",
            current_revision: 1,
            current_withdrawn: false,
            members_v2: &members,
            join_seat_marker_agents: BTreeSet::new(),
            group_id: "g1",
        };
        let err = validate_apply(&ctx, &commit, ActionKind::AdminOrHigher).unwrap_err();
        assert!(matches!(err, ApplyError::StaleRevision { got: 1, have: 1 }));
        let _ = owner_hex;
    }

    fn apply_at(current: u64, revision: u64, prev: &str) -> Result<(), ApplyError> {
        let kp = AgentKeypair::generate().unwrap();
        let signer_hex = hex::encode(kp.agent_id().as_bytes());
        let members = BTreeMap::from([(signer_hex.clone(), make_owner(&signer_hex))]);
        let commit = GroupStateCommit::sign(
            "g1".into(),
            revision,
            Some(prev.into()),
            "r".into(),
            "p".into(),
            "m".into(),
            None,
            false,
            0,
            &kp,
        )
        .unwrap();
        let ctx = ApplyContext {
            current_state_hash: "head",
            current_revision: current,
            current_withdrawn: false,
            members_v2: &members,
            join_seat_marker_agents: BTreeSet::new(),
            group_id: "g1",
        };
        validate_apply(&ctx, &commit, ActionKind::AdminOrHigher)
    }

    #[test]
    fn validate_apply_accepts_only_the_exact_successor() {
        assert_eq!(apply_at(4, 5, "head"), Ok(()));
        assert_eq!(apply_at(u64::MAX - 1, u64::MAX, "head"), Ok(()));
        for jump in [6, 7, u64::MAX] {
            assert!(
                matches!(apply_at(4, jump, "head"), Err(ApplyError::Invariant(_))),
                "jump to {jump}"
            );
        }
        for used in [0, 3, 4] {
            assert_eq!(
                apply_at(4, used, "head"),
                Err(ApplyError::StaleRevision { got: used, have: 4 })
            );
        }
    }

    #[test]
    fn validate_apply_at_max_revision_refuses_without_overflow() {
        for revision in [0, 1, u64::MAX] {
            assert_eq!(
                apply_at(u64::MAX, revision, "head"),
                Err(ApplyError::StaleRevision {
                    got: revision,
                    have: u64::MAX
                })
            );
        }
    }

    #[test]
    fn validate_apply_keeps_prev_hash_mismatch_for_a_gapped_commit() {
        assert!(matches!(
            apply_at(4, 7, "later-head"),
            Err(ApplyError::PrevHashMismatch { .. })
        ));
    }

    #[test]
    fn validate_apply_rejects_non_member_request_revision_jump() {
        let owner = "aa".repeat(32);
        let members = BTreeMap::from([(owner.clone(), make_owner(&owner))]);
        let outsider = AgentKeypair::generate().unwrap();
        let ctx = ApplyContext {
            current_state_hash: "head",
            current_revision: 4,
            current_withdrawn: false,
            members_v2: &members,
            join_seat_marker_agents: BTreeSet::new(),
            group_id: "g1",
        };
        let request = |revision| {
            GroupStateCommit::sign(
                "g1".into(),
                revision,
                Some("head".into()),
                "r".into(),
                "p".into(),
                "m".into(),
                None,
                false,
                0,
                &outsider,
            )
            .unwrap()
        };
        assert!(matches!(
            validate_apply(&ctx, &request(u64::MAX), ActionKind::NonMemberRequest),
            Err(ApplyError::Invariant(_))
        ));
        assert_eq!(
            validate_apply(&ctx, &request(5), ActionKind::NonMemberRequest),
            Ok(())
        );
    }

    #[test]
    fn validate_apply_rejects_prev_hash_break() {
        let kp = AgentKeypair::generate().unwrap();
        let signer_hex = hex::encode(kp.agent_id().as_bytes());
        let mut members = BTreeMap::new();
        members.insert(signer_hex.clone(), make_owner(&signer_hex));

        let commit = GroupStateCommit::sign(
            "g1".into(),
            2,
            Some("wrong-prev".into()),
            "r".into(),
            "p".into(),
            "m".into(),
            None,
            false,
            0,
            &kp,
        )
        .unwrap();
        let ctx = ApplyContext {
            current_state_hash: "current-real",
            current_revision: 1,
            current_withdrawn: false,
            members_v2: &members,
            join_seat_marker_agents: BTreeSet::new(),
            group_id: "g1",
        };
        let err = validate_apply(&ctx, &commit, ActionKind::AdminOrHigher).unwrap_err();
        assert!(matches!(err, ApplyError::PrevHashMismatch { .. }));
    }

    #[test]
    fn validate_apply_rejects_unauthorized_admin_action() {
        let kp = AgentKeypair::generate().unwrap();
        let signer_hex = hex::encode(kp.agent_id().as_bytes());
        let owner_hex = "ff".repeat(32);
        let mut members = BTreeMap::new();
        members.insert(owner_hex.clone(), make_owner(&owner_hex));
        members.insert(
            signer_hex.clone(),
            make_member(&signer_hex, GroupRole::Member),
        );

        let commit = GroupStateCommit::sign(
            "g1".into(),
            2,
            Some("current".into()),
            "r".into(),
            "p".into(),
            "m".into(),
            None,
            false,
            0,
            &kp,
        )
        .unwrap();
        let ctx = ApplyContext {
            current_state_hash: "current",
            current_revision: 1,
            current_withdrawn: false,
            members_v2: &members,
            join_seat_marker_agents: BTreeSet::new(),
            group_id: "g1",
        };
        let err = validate_apply(&ctx, &commit, ActionKind::AdminOrHigher).unwrap_err();
        assert!(matches!(err, ApplyError::Unauthorized { .. }));
    }

    #[test]
    fn validate_apply_allows_admin_action_from_admin() {
        let kp = AgentKeypair::generate().unwrap();
        let signer_hex = hex::encode(kp.agent_id().as_bytes());
        let owner_hex = "ff".repeat(32);
        let mut members = BTreeMap::new();
        members.insert(owner_hex.clone(), make_owner(&owner_hex));
        members.insert(
            signer_hex.clone(),
            make_member(&signer_hex, GroupRole::Admin),
        );

        let commit = GroupStateCommit::sign(
            "g1".into(),
            2,
            Some("current".into()),
            "r".into(),
            "p".into(),
            "m".into(),
            None,
            false,
            0,
            &kp,
        )
        .unwrap();
        let ctx = ApplyContext {
            current_state_hash: "current",
            current_revision: 1,
            current_withdrawn: false,
            members_v2: &members,
            join_seat_marker_agents: BTreeSet::new(),
            group_id: "g1",
        };
        validate_apply(&ctx, &commit, ActionKind::AdminOrHigher).unwrap();
    }

    #[test]
    fn validate_apply_rejects_live_withdrawal_without_terminal_context() {
        let kp = AgentKeypair::generate().unwrap();
        let signer_hex = hex::encode(kp.agent_id().as_bytes());
        let mut members = BTreeMap::new();
        members.insert(
            signer_hex.clone(),
            make_member(&signer_hex, GroupRole::Admin),
        );

        let commit = GroupStateCommit::sign(
            "g1".into(),
            2,
            Some("current".into()),
            "r".into(),
            "p".into(),
            "m".into(),
            None,
            true,
            0,
            &kp,
        )
        .unwrap();
        let ctx = ApplyContext {
            current_state_hash: "current",
            current_revision: 1,
            current_withdrawn: false,
            members_v2: &members,
            join_seat_marker_agents: BTreeSet::new(),
            group_id: "g1",
        };

        let err = validate_apply(&ctx, &commit, ActionKind::AdminOrHigher).unwrap_err();
        assert!(
            matches!(err, ApplyError::Invariant(ref msg) if msg == "live withdrawal commit requires explicit terminal validation"),
            "raw validate_apply must not authorize live withdrawal: {err}"
        );

        validate_apply_terminal(&ctx, &commit, ActionKind::AdminOrHigher).unwrap();
    }

    #[test]
    fn validate_apply_terminal_rejects_non_admin_withdrawal() {
        let kp = AgentKeypair::generate().unwrap();
        let signer_hex = hex::encode(kp.agent_id().as_bytes());
        let admin_hex = "ff".repeat(32);
        let mut members = BTreeMap::new();
        members.insert(admin_hex.clone(), make_member(&admin_hex, GroupRole::Admin));
        members.insert(
            signer_hex.clone(),
            make_member(&signer_hex, GroupRole::Member),
        );

        let commit = GroupStateCommit::sign(
            "g1".into(),
            2,
            Some("current".into()),
            "r".into(),
            "p".into(),
            "m".into(),
            None,
            true,
            0,
            &kp,
        )
        .unwrap();
        let ctx = ApplyContext {
            current_state_hash: "current",
            current_revision: 1,
            current_withdrawn: false,
            members_v2: &members,
            join_seat_marker_agents: BTreeSet::new(),
            group_id: "g1",
        };

        let err = validate_apply_terminal(&ctx, &commit, ActionKind::AdminOrHigher).unwrap_err();
        assert!(matches!(err, ApplyError::Unauthorized { .. }));
    }

    #[test]
    fn active_signer_role_matches_single_non_canonical_key_and_fails_closed_on_duplicates() {
        let kp = AgentKeypair::generate().unwrap();
        let lower = hex::encode(kp.agent_id().as_bytes());
        let upper = lower.to_ascii_uppercase();
        assert_ne!(lower, upper);

        let mut single = BTreeMap::new();
        single.insert(upper.clone(), make_member(&upper, GroupRole::Member));
        assert_eq!(active_signer_role(&single, &lower), Some(GroupRole::Member));

        let commit = GroupStateCommit::sign(
            "g1".into(),
            2,
            Some("current".into()),
            "r".into(),
            "p".into(),
            "m".into(),
            None,
            false,
            0,
            &kp,
        )
        .unwrap();
        let ctx = ApplyContext {
            current_state_hash: "current",
            current_revision: 1,
            current_withdrawn: false,
            members_v2: &single,
            join_seat_marker_agents: BTreeSet::new(),
            group_id: "g1",
        };
        assert!(validate_apply(&ctx, &commit, ActionKind::MemberSelf).is_ok());

        let mut dup = single.clone();
        dup.insert(lower.clone(), make_member(&lower, GroupRole::Admin));
        assert_eq!(active_signer_role(&dup, &lower), None);
        let dup_ctx = ApplyContext {
            members_v2: &dup,
            ..ctx
        };
        assert!(matches!(
            validate_apply(&dup_ctx, &commit, ActionKind::MemberSelf),
            Err(ApplyError::Unauthorized { .. })
        ));
    }

    #[test]
    fn enforce_last_admin_invariant_ignores_shadowed_duplicate_admin() {
        let lower = hex::encode([0xabu8; 32]);
        let upper = lower.to_ascii_uppercase();
        assert_ne!(lower, upper);

        let mut banned_shadow = make_member(&lower, GroupRole::Guest);
        banned_shadow.state = GroupMemberState::Banned;
        let mut members = BTreeMap::new();
        members.insert(lower, banned_shadow);
        members.insert(upper.clone(), make_member(&upper, GroupRole::Admin));

        assert!(enforce_last_admin_invariant(&members, false).is_err());

        let mut removed_shadow = make_member(&hex::encode([0xabu8; 32]), GroupRole::Guest);
        removed_shadow.state = GroupMemberState::Removed;
        let mut with_removed = BTreeMap::new();
        with_removed.insert(hex::encode([0xabu8; 32]), removed_shadow);
        with_removed.insert(upper.clone(), make_member(&upper, GroupRole::Admin));

        assert!(enforce_last_admin_invariant(&with_removed, false).is_ok());
    }

    #[test]
    fn validate_apply_terminal_blocks_banned_active_duplicate_sole_member() {
        let kp = AgentKeypair::generate().unwrap();
        let lower = hex::encode(kp.agent_id().as_bytes());
        let upper = lower.to_ascii_uppercase();
        assert_ne!(lower, upper);

        let mut banned_row = make_member(&lower, GroupRole::Guest);
        banned_row.state = GroupMemberState::Banned;
        let mut members = BTreeMap::new();
        members.insert(lower, banned_row);
        members.insert(upper.clone(), make_member(&upper, GroupRole::Member));

        let commit = GroupStateCommit::sign(
            "g1".into(),
            2,
            Some("current".into()),
            "r".into(),
            "p".into(),
            "m".into(),
            None,
            true,
            0,
            &kp,
        )
        .unwrap();
        let ctx = ApplyContext {
            current_state_hash: "current",
            current_revision: 1,
            current_withdrawn: false,
            members_v2: &members,
            join_seat_marker_agents: BTreeSet::new(),
            group_id: "g1",
        };
        assert!(matches!(
            validate_apply_terminal(&ctx, &commit, ActionKind::AdminOrHigher),
            Err(ApplyError::Unauthorized { .. })
        ));
    }

    #[test]
    fn validate_apply_terminal_allows_sole_member_in_being_non_admin() {
        let kp = AgentKeypair::generate().unwrap();
        let signer_hex = hex::encode(kp.agent_id().as_bytes());
        let mut members = BTreeMap::new();
        members.insert(
            signer_hex.clone(),
            make_member(&signer_hex, GroupRole::Member),
        );

        let commit = GroupStateCommit::sign(
            "g1".into(),
            2,
            Some("current".into()),
            "r".into(),
            "p".into(),
            "m".into(),
            None,
            true,
            0,
            &kp,
        )
        .unwrap();
        let ctx = ApplyContext {
            current_state_hash: "current",
            current_revision: 1,
            current_withdrawn: false,
            members_v2: &members,
            join_seat_marker_agents: BTreeSet::new(),
            group_id: "g1",
        };

        assert!(validate_apply_terminal(&ctx, &commit, ActionKind::AdminOrHigher).is_ok());
        let non_terminal = GroupStateCommit::sign(
            "g1".into(),
            2,
            Some("current".into()),
            "r".into(),
            "p".into(),
            "m".into(),
            None,
            false,
            0,
            &kp,
        )
        .unwrap();
        let err = validate_apply(&ctx, &non_terminal, ActionKind::AdminOrHigher).unwrap_err();
        assert!(
            matches!(err, ApplyError::Unauthorized { .. }),
            "sole-member authority must not leak into ordinary admin acts"
        );
    }

    #[test]
    fn validate_apply_terminal_rejects_nmr_withdrawal_from_sole_pending_member() {
        let kp = AgentKeypair::generate().unwrap();
        let signer_hex = hex::encode(kp.agent_id().as_bytes());
        let mut members = BTreeMap::new();
        let mut pending_owner = make_owner(&signer_hex);
        pending_owner.state = GroupMemberState::Pending;
        members.insert(signer_hex.clone(), pending_owner);

        let commit = GroupStateCommit::sign(
            "g1".into(),
            2,
            Some("current".into()),
            "r".into(),
            "p".into(),
            "m".into(),
            None,
            true,
            0,
            &kp,
        )
        .unwrap();
        let ctx = ApplyContext {
            current_state_hash: "current",
            current_revision: 1,
            current_withdrawn: false,
            members_v2: &members,
            join_seat_marker_agents: BTreeSet::new(),
            group_id: "g1",
        };

        let err = validate_apply_terminal(&ctx, &commit, ActionKind::NonMemberRequest).unwrap_err();
        assert!(
            matches!(
                err,
                ApplyError::Unauthorized { action, .. }
                    if action == ActionKind::NonMemberRequest.name()
            ),
            "a pending sole member's NonMemberRequest must not withdraw the group: {err}"
        );
    }

    #[test]
    fn validate_apply_terminal_rejects_nmr_withdrawal_from_sole_active_member() {
        let kp = AgentKeypair::generate().unwrap();
        let signer_hex = hex::encode(kp.agent_id().as_bytes());
        let mut members = BTreeMap::new();
        members.insert(
            signer_hex.clone(),
            make_member(&signer_hex, GroupRole::Member),
        );

        let commit = GroupStateCommit::sign(
            "g1".into(),
            2,
            Some("current".into()),
            "r".into(),
            "p".into(),
            "m".into(),
            None,
            true,
            0,
            &kp,
        )
        .unwrap();
        let ctx = ApplyContext {
            current_state_hash: "current",
            current_revision: 1,
            current_withdrawn: false,
            members_v2: &members,
            join_seat_marker_agents: BTreeSet::new(),
            group_id: "g1",
        };

        let err = validate_apply_terminal(&ctx, &commit, ActionKind::NonMemberRequest).unwrap_err();
        assert!(
            matches!(err, ApplyError::Unauthorized { .. }),
            "an active sole member's NonMemberRequest must not withdraw the group: {err}"
        );
    }

    #[test]
    fn validate_apply_allows_nmr_non_terminal_from_sole_pending_member() {
        let kp = AgentKeypair::generate().unwrap();
        let signer_hex = hex::encode(kp.agent_id().as_bytes());
        let mut members = BTreeMap::new();
        let mut pending_owner = make_owner(&signer_hex);
        pending_owner.state = GroupMemberState::Pending;
        members.insert(signer_hex.clone(), pending_owner);

        let commit = GroupStateCommit::sign(
            "g1".into(),
            2,
            Some("current".into()),
            "r".into(),
            "p".into(),
            "m".into(),
            None,
            false,
            0,
            &kp,
        )
        .unwrap();
        let ctx = ApplyContext {
            current_state_hash: "current",
            current_revision: 1,
            current_withdrawn: false,
            members_v2: &members,
            join_seat_marker_agents: BTreeSet::new(),
            group_id: "g1",
        };

        validate_apply(&ctx, &commit, ActionKind::NonMemberRequest).unwrap();
    }

    #[test]
    fn validate_apply_terminal_rejects_nmr_withdrawal_from_outsider() {
        let kp = AgentKeypair::generate().unwrap();
        let admin_hex = "ff".repeat(32);
        let mut members = BTreeMap::new();
        members.insert(admin_hex.clone(), make_member(&admin_hex, GroupRole::Admin));

        let commit = GroupStateCommit::sign(
            "g1".into(),
            2,
            Some("current".into()),
            "r".into(),
            "p".into(),
            "m".into(),
            None,
            true,
            0,
            &kp,
        )
        .unwrap();
        let ctx = ApplyContext {
            current_state_hash: "current",
            current_revision: 1,
            current_withdrawn: false,
            members_v2: &members,
            join_seat_marker_agents: BTreeSet::new(),
            group_id: "g1",
        };

        let err = validate_apply_terminal(&ctx, &commit, ActionKind::NonMemberRequest).unwrap_err();
        assert!(
            matches!(err, ApplyError::Unauthorized { .. }),
            "an outsider's NonMemberRequest must not withdraw the group: {err}"
        );
    }

    #[test]
    fn validate_apply_terminal_rejects_non_withdrawn_commit() {
        let kp = AgentKeypair::generate().unwrap();
        let signer_hex = hex::encode(kp.agent_id().as_bytes());
        let mut members = BTreeMap::new();
        members.insert(
            signer_hex.clone(),
            make_member(&signer_hex, GroupRole::Admin),
        );

        let commit = GroupStateCommit::sign(
            "g1".into(),
            2,
            Some("current".into()),
            "r".into(),
            "p".into(),
            "m".into(),
            None,
            false,
            0,
            &kp,
        )
        .unwrap();
        let ctx = ApplyContext {
            current_state_hash: "current",
            current_revision: 1,
            current_withdrawn: false,
            members_v2: &members,
            join_seat_marker_agents: BTreeSet::new(),
            group_id: "g1",
        };

        let err = validate_apply_terminal(&ctx, &commit, ActionKind::AdminOrHigher).unwrap_err();
        assert!(
            matches!(err, ApplyError::Invariant(ref msg) if msg == "terminal validation requires withdrawn commit"),
            "terminal validator must accept only withdrawn commits: {err}"
        );
    }

    #[test]
    fn validate_apply_rejects_post_withdrawal_non_withdrawal() {
        let kp = AgentKeypair::generate().unwrap();
        let signer_hex = hex::encode(kp.agent_id().as_bytes());
        let mut members = BTreeMap::new();
        members.insert(signer_hex.clone(), make_owner(&signer_hex));

        let commit = GroupStateCommit::sign(
            "g1".into(),
            3,
            Some("current".into()),
            "r".into(),
            "p".into(),
            "m".into(),
            None,
            false,
            0,
            &kp,
        )
        .unwrap();
        let ctx = ApplyContext {
            current_state_hash: "current",
            current_revision: 2,
            current_withdrawn: true,
            members_v2: &members,
            join_seat_marker_agents: BTreeSet::new(),
            group_id: "g1",
        };
        let err = validate_apply(&ctx, &commit, ActionKind::AdminOrHigher).unwrap_err();
        assert!(matches!(err, ApplyError::Withdrawn));
    }

    #[test]
    fn validate_apply_rejects_wrong_group_id() {
        let kp = AgentKeypair::generate().unwrap();
        let signer_hex = hex::encode(kp.agent_id().as_bytes());
        let mut members = BTreeMap::new();
        members.insert(signer_hex.clone(), make_owner(&signer_hex));

        let commit = GroupStateCommit::sign(
            "g-wrong".into(),
            2,
            Some("current".into()),
            "r".into(),
            "p".into(),
            "m".into(),
            None,
            false,
            0,
            &kp,
        )
        .unwrap();
        let ctx = ApplyContext {
            current_state_hash: "current",
            current_revision: 1,
            current_withdrawn: false,
            members_v2: &members,
            join_seat_marker_agents: BTreeSet::new(),
            group_id: "g-right",
        };
        let err = validate_apply(&ctx, &commit, ActionKind::AdminOrHigher).unwrap_err();
        assert!(matches!(err, ApplyError::GroupIdMismatch { .. }));
    }

    #[test]
    fn digest_only_member_hashes_identically_to_byte_bearing() {
        let user = crate::identity::UserKeypair::generate().unwrap();
        let agent = crate::identity::AgentKeypair::generate().unwrap();
        let cert = crate::identity::AgentCertificate::issue(&user, &agent).unwrap();
        let agent_hex = hex::encode(agent.agent_id().as_bytes());

        let mut byte_bearing = BTreeMap::new();
        let mut m = make_member(&agent_hex, GroupRole::Member);
        m.certificate = Some(cert.clone());
        byte_bearing.insert(agent_hex.clone(), m);
        let root_with_bytes = compute_roster_root(&byte_bearing);

        let mut digest_only = byte_bearing.clone();
        let stripped = digest_only.get_mut(&agent_hex).unwrap();
        stripped.certificate = None;
        stripped.certificate_digest =
            Some(crate::groups::owner_cert::certificate_digest_hex(&cert));
        assert_eq!(
            compute_roster_root(&digest_only),
            root_with_bytes,
            "digest-only and byte-bearing forms of the same member must share a roster root"
        );

        assert_eq!(
            roster_root_of_projection(&roster_projection(&digest_only)),
            root_with_bytes
        );
        assert_eq!(
            roster_root_of_projection(&roster_projection(&byte_bearing)),
            root_with_bytes
        );

        let mut no_commitment = digest_only.clone();
        no_commitment
            .get_mut(&agent_hex)
            .unwrap()
            .certificate_digest = None;
        assert_ne!(
            compute_roster_root(&no_commitment),
            root_with_bytes,
            "a member with no cert and no digest is a different committed roster"
        );
    }

    #[test]
    fn snapshot_certificate_field_is_wire_additive_with_unchanged_root() {
        let user = crate::identity::UserKeypair::generate().unwrap();
        let agent = crate::identity::AgentKeypair::generate().unwrap();
        let cert = crate::identity::AgentCertificate::issue(&user, &agent).unwrap();
        let agent_hex = hex::encode(agent.agent_id().as_bytes());

        let mut members = BTreeMap::new();
        let mut m = make_member(&agent_hex, GroupRole::Member);
        m.certificate = Some(cert.clone());
        m.certificate_digest = Some(crate::groups::owner_cert::certificate_digest_hex(&cert));
        members.insert(agent_hex.clone(), m);

        let with_bytes = roster_projection(&members);
        assert!(
            with_bytes
                .get(&agent_hex)
                .is_some_and(|snap| snap.certificate.is_some()),
            "a byte-bearing seat projects its bytes into the snapshot"
        );
        let root_with_bytes = roster_root_of_projection(&with_bytes);
        assert_eq!(compute_roster_root(&members), root_with_bytes);

        let mut stripped = with_bytes.clone();
        stripped.get_mut(&agent_hex).unwrap().certificate = None;
        let legacy_payload =
            serde_json::to_value(&stripped[&agent_hex]).expect("legacy payload encodes");
        assert!(
            legacy_payload.get("certificate").is_none(),
            "a stripped snapshot carries no certificate key on the wire"
        );
        let decoded: BTreeMap<String, RosterMemberSnapshot> = {
            let mut map = serde_json::Map::new();
            map.insert(agent_hex.clone(), legacy_payload);
            serde_json::from_value(serde_json::Value::Object(map))
                .expect("a legacy payload without the field decodes")
        };
        assert_eq!(
            decoded, stripped,
            "the decoded legacy form is the stripped snapshot"
        );
        assert_eq!(
            roster_root_of_projection(&decoded),
            root_with_bytes,
            "the legacy form re-derives the same signed root"
        );

        let round_trip: BTreeMap<String, RosterMemberSnapshot> =
            serde_json::from_value(serde_json::to_value(&with_bytes).expect("encodes"))
                .expect("the byte-bearing payload decodes");
        assert_eq!(round_trip, with_bytes);
        assert_eq!(
            round_trip[&agent_hex].certificate, with_bytes[&agent_hex].certificate,
            "equality ignores the carriage bytes, so compare them directly"
        );
        assert_eq!(roster_root_of_projection(&round_trip), root_with_bytes);
    }

    #[test]
    fn digest_only_projection_strips_bytes_and_bad_certificate_fails_closed() {
        let user = crate::identity::UserKeypair::generate().unwrap();
        let agent = crate::identity::AgentKeypair::generate().unwrap();
        let cert = crate::identity::AgentCertificate::issue(&user, &agent).unwrap();
        let agent_hex = hex::encode(agent.agent_id().as_bytes());

        let mut members = BTreeMap::new();
        let mut m = make_member(&agent_hex, GroupRole::Member);
        m.certificate = Some(cert.clone());
        m.certificate_digest = Some(crate::groups::owner_cert::certificate_digest_hex(&cert));
        members.insert(agent_hex.clone(), m);

        let with_bytes = roster_projection(&members);
        let digest_only = roster_projection_digest_only(&members);
        assert!(digest_only[&agent_hex].certificate.is_none());
        assert_eq!(
            digest_only[&agent_hex].certificate_digest,
            with_bytes[&agent_hex].certificate_digest
        );
        assert_eq!(
            roster_root_of_projection(&digest_only),
            roster_root_of_projection(&with_bytes)
        );

        let mut payload = serde_json::to_value(&with_bytes[&agent_hex]).expect("encodes");
        payload["certificate"] = serde_json::json!("not base64!");
        let decoded: Result<RosterMemberSnapshot, _> = serde_json::from_value(payload);
        assert!(decoded.is_err(), "a malformed certificate fails closed");
        let mut oversized = serde_json::to_value(&with_bytes[&agent_hex]).expect("encodes");
        oversized["certificate"] = serde_json::json!("A".repeat(100_000));
        assert!(
            serde_json::from_value::<RosterMemberSnapshot>(oversized).is_err(),
            "an oversized certificate string fails closed before decoding"
        );
        let mut not_bincode = serde_json::to_value(&with_bytes[&agent_hex]).expect("encodes");
        not_bincode["certificate"] = serde_json::json!("AAAAAAAA");
        assert!(
            serde_json::from_value::<RosterMemberSnapshot>(not_bincode).is_err(),
            "valid base64 that is not a certificate fails closed"
        );
        use base64::Engine as _;
        let big: Vec<u8> = vec![0u8; 65_536];
        let mut under_cap = serde_json::to_value(&with_bytes[&agent_hex]).expect("encodes");
        under_cap["certificate"] =
            serde_json::json!(base64::engine::general_purpose::STANDARD.encode(big));
        assert!(
            serde_json::from_value::<RosterMemberSnapshot>(under_cap).is_err(),
            "a payload under the string cap but over the bincode limit fails closed"
        );
    }

    #[test]
    fn snapshot_equality_ignores_carriage_bytes() {
        let user = crate::identity::UserKeypair::generate().unwrap();
        let agent = crate::identity::AgentKeypair::generate().unwrap();
        let cert = crate::identity::AgentCertificate::issue(&user, &agent).unwrap();
        let agent_hex = hex::encode(agent.agent_id().as_bytes());
        let other_hex = hex_id(0x99);

        let mut members = BTreeMap::new();
        let mut m = make_member(&agent_hex, GroupRole::Member);
        m.certificate = Some(cert.clone());
        m.certificate_digest = Some(crate::groups::owner_cert::certificate_digest_hex(&cert));
        members.insert(agent_hex.clone(), m);
        members.insert(
            other_hex.clone(),
            make_member(&other_hex, GroupRole::Member),
        );

        let with_bytes = roster_projection(&members);
        assert!(with_bytes[&agent_hex].certificate.is_some());
        assert!(with_bytes[&other_hex].certificate.is_none());
        let mut stripped = with_bytes.clone();
        for snapshot in stripped.values_mut() {
            snapshot.certificate = None;
        }
        assert_eq!(
            with_bytes, stripped,
            "a mixed roster equals its byte-stripped committed form"
        );

        let mut re_keyed = stripped;
        re_keyed.get_mut(&agent_hex).unwrap().certificate_digest = Some("ff".repeat(32));
        assert_ne!(
            with_bytes, re_keyed,
            "a different committed digest is a different state"
        );
    }

    use crate::identity::AgentKeypair;

    fn snap(role: GroupRole, state: GroupMemberState) -> RosterMemberSnapshot {
        RosterMemberSnapshot {
            role,
            state,
            treekem_key_package_hash: None,
            certificate_digest: None,
            certificate: None,
        }
    }

    fn hex_id(byte: u8) -> String {
        std::iter::repeat_n(format!("{byte:02x}"), 32).collect()
    }

    struct WalkFixture {
        group_id: String,
        base_state_hash: String,
        base: BTreeMap<String, RosterMemberSnapshot>,
        meta: GroupPublicMeta,
        policy_hash: String,
        a: AgentKeypair,
        b: AgentKeypair,
    }

    fn walk_fixture() -> WalkFixture {
        let mut base = BTreeMap::new();
        base.insert(
            hex_id(0xA1),
            snap(GroupRole::Admin, GroupMemberState::Active),
        );
        base.insert(
            hex_id(0xB2),
            snap(GroupRole::Admin, GroupMemberState::Active),
        );
        WalkFixture {
            group_id: "c0".repeat(32),
            base_state_hash: "ab".repeat(32),
            base,
            meta: GroupPublicMeta {
                name: "walk".to_string(),
                ..GroupPublicMeta::default()
            },
            policy_hash: compute_policy_hash(&GroupPolicy::default()),
            a: AgentKeypair::generate().expect("A keypair"),
            b: AgentKeypair::generate().expect("B keypair"),
        }
    }

    impl WalkFixture {
        fn a_id(&self) -> String {
            hex::encode(self.a.agent_id().as_bytes())
        }

        fn b_id(&self) -> String {
            hex::encode(self.b.agent_id().as_bytes())
        }

        fn with_real_ids(&mut self) {
            let a = self.base.remove(&hex_id(0xA1)).expect("A seat");
            let b = self.base.remove(&hex_id(0xB2)).expect("B seat");
            self.base.insert(self.a_id(), a);
            self.base.insert(self.b_id(), b);
        }

        fn base<'a>(&'a self, revision: u64, state_hash: &'a str) -> AlternateChainBase<'a> {
            AlternateChainBase {
                group_id: &self.group_id,
                base_revision: revision,
                base_state_hash: state_hash,
                roster: &self.base,
                meta: &self.meta,
                policy_hash: &self.policy_hash,
            }
        }

        #[allow(clippy::too_many_arguments)]
        fn link_signed(
            &self,
            signer: &AgentKeypair,
            revision: u64,
            prev: &str,
            roster: BTreeMap<String, RosterMemberSnapshot>,
            withdrawn: bool,
            policy_override: Option<&str>,
        ) -> RetainedCommit {
            let commit = GroupStateCommit::sign(
                self.group_id.clone(),
                revision,
                Some(prev.to_string()),
                roster_root_of_projection(&roster),
                policy_override.unwrap_or(&self.policy_hash).to_string(),
                compute_public_meta_hash(&self.meta),
                None,
                withdrawn,
                9_000,
                signer,
            )
            .expect("signed link");
            RetainedCommit {
                commit,
                roster,
                meta: Some(self.meta.clone()),
            }
        }

        fn link(
            &self,
            signer: &AgentKeypair,
            revision: u64,
            prev: &str,
            roster: BTreeMap<String, RosterMemberSnapshot>,
        ) -> RetainedCommit {
            self.link_signed(signer, revision, prev, roster, false, None)
        }

        fn terminal(&self, signer: &AgentKeypair, revision: u64, prev: &str) -> GroupStateCommit {
            GroupStateCommit::sign(
                self.group_id.clone(),
                revision,
                Some(prev.to_string()),
                roster_root_of_projection(&self.base),
                self.policy_hash.clone(),
                compute_public_meta_hash(&self.meta),
                None,
                false,
                9_001,
                signer,
            )
            .expect("signed terminal")
        }
    }

    #[test]
    fn alternate_walk_promoted_admin_accepted() {
        let mut f = walk_fixture();
        f.with_real_ids();
        f.base
            .insert(f.b_id(), snap(GroupRole::Member, GroupMemberState::Active));
        let base_hash = f.base_state_hash.clone();

        let mut promoted = f.base.clone();
        promoted.insert(f.b_id(), snap(GroupRole::Admin, GroupMemberState::Active));
        let link = f.link(&f.a, 2, &base_hash, promoted.clone());

        let terminal = f.terminal(&f.b, 3, &link.commit.state_hash);
        let head = validate_alternate_chain(
            &f.base(1, &base_hash),
            std::slice::from_ref(&link),
            &terminal,
        )
        .expect("promoted-admin chain validates");
        assert_eq!(head.revision, 2);
        assert_eq!(head.roster, promoted);
        assert_eq!(head.state_hash, link.commit.state_hash);

        let direct = f.terminal(&f.b, 2, &base_hash);
        let err = validate_alternate_chain(&f.base(1, &base_hash), &[], &direct)
            .expect_err("member signer refused against the base roster");
        assert_eq!(
            err,
            "terminal committer is not an active admin in the reconstructed predecessor roster"
        );
    }

    #[test]
    fn alternate_walk_removed_admin_refused() {
        let mut f = walk_fixture();
        f.with_real_ids();
        let base_hash = f.base_state_hash.clone();

        let mut without_a = f.base.clone();
        without_a.remove(&f.a_id());
        let removal = f.link(&f.b, 2, &base_hash, without_a.clone());

        let mut a_back = without_a.clone();
        a_back.insert(f.a_id(), snap(GroupRole::Admin, GroupMemberState::Active));
        let stale = f.link(&f.a, 3, &removal.commit.state_hash, a_back);
        let err = validate_alternate_chain(
            &f.base(1, &base_hash),
            &[removal.clone(), stale],
            &f.terminal(&f.b, 4, &"cd".repeat(32)),
        )
        .expect_err("removed admin cannot commit later links");
        assert_eq!(
            err,
            "link committer is not an active admin in the RECONSTRUCTED predecessor roster"
        );

        let stale_terminal = f.terminal(&f.a, 3, &removal.commit.state_hash);
        let err = validate_alternate_chain(
            &f.base(1, &base_hash),
            std::slice::from_ref(&removal),
            &stale_terminal,
        )
        .expect_err("removed admin cannot commit the terminal");
        assert_eq!(
            err,
            "terminal committer is not an active admin in the reconstructed predecessor roster"
        );
    }

    #[test]
    fn alternate_walk_at_max_revision_does_not_wrap() {
        let mut f = walk_fixture();
        f.with_real_ids();
        let base_hash = f.base_state_hash.clone();

        let wrapped = f.link(&f.a, 0, &base_hash, f.base.clone());
        let err = validate_alternate_chain(
            &f.base(u64::MAX, &base_hash),
            std::slice::from_ref(&wrapped),
            &f.terminal(&f.a, 1, &wrapped.commit.state_hash),
        )
        .expect_err("no link can follow the last revision");
        assert_eq!(err, "chain is not consecutive from the stub revision");

        let last = f.link(&f.a, u64::MAX, &base_hash, f.base.clone());
        let err = validate_alternate_chain(
            &f.base(u64::MAX - 1, &base_hash),
            std::slice::from_ref(&last),
            &f.terminal(&f.a, 0, &last.commit.state_hash),
        )
        .expect_err("no terminal can follow the last revision");
        assert_eq!(
            err,
            "terminal commit does not chain from the reconstructed head"
        );
    }

    #[test]
    fn alternate_walk_structural_refusals() {
        let mut f = walk_fixture();
        f.with_real_ids();
        let base_hash = f.base_state_hash.clone();
        let chain_roster = f.base.clone();

        let skip = f.link(&f.a, 3, &base_hash, chain_roster.clone());
        let err = validate_alternate_chain(
            &f.base(1, &base_hash),
            std::slice::from_ref(&skip),
            &f.terminal(&f.a, 4, &"dd".repeat(32)),
        )
        .expect_err("non-consecutive refused");
        assert_eq!(err, "chain is not consecutive from the stub revision");

        let unlink = f.link(&f.a, 2, &"ee".repeat(32), chain_roster.clone());
        let err = validate_alternate_chain(
            &f.base(1, &base_hash),
            std::slice::from_ref(&unlink),
            &f.terminal(&f.a, 3, &"dd".repeat(32)),
        )
        .expect_err("broken linkage refused");
        assert_eq!(
            err,
            "chain prev_state_hash linkage broken (stale or forked chain)"
        );

        let policy_shift = f.link_signed(
            &f.a,
            2,
            &base_hash,
            chain_roster.clone(),
            false,
            Some(&"ff".repeat(32)),
        );
        let err = validate_alternate_chain(
            &f.base(1, &base_hash),
            std::slice::from_ref(&policy_shift),
            &f.terminal(&f.a, 3, &"dd".repeat(32)),
        )
        .expect_err("policy change refused");
        assert_eq!(
            err,
            "policy changed inside the gap (unreconstructable without the event)"
        );

        let withdrawn = f.link_signed(&f.a, 2, &base_hash, chain_roster.clone(), true, None);
        let after = f.link(&f.b, 3, &withdrawn.commit.state_hash, chain_roster);
        let err = validate_alternate_chain(
            &f.base(1, &base_hash),
            &[withdrawn, after],
            &f.terminal(&f.b, 4, &"dd".repeat(32)),
        )
        .expect_err("post-withdrawal link refused");
        assert_eq!(err, "link follows a withdrawn (terminal) link in the chain");
    }

    fn reject_commit(keypair: &AgentKeypair) -> GroupStateCommit {
        GroupStateCommit::sign(
            "g1623".to_string(),
            7,
            Some("aa".repeat(32)),
            "bb".repeat(32),
            "cc".repeat(32),
            "dd".repeat(32),
            None,
            false,
            9_000,
            keypair,
        )
        .expect("commit")
    }

    /// Pinned vector: the signed bytes of the reject binding. A change to
    /// this layout changes signed content; old bindings stop verifying.
    #[test]
    fn join_request_reject_signable_bytes_are_pinned() {
        let commit = GroupStateCommit {
            group_id: "g1".to_string(),
            revision: 0x0102,
            prev_state_hash: None,
            roster_root: "unsigned-here".to_string(),
            policy_hash: "unsigned-here".to_string(),
            public_meta_hash: "unsigned-here".to_string(),
            security_binding: None,
            state_hash: "5a5a".to_string(),
            withdrawn: false,
            committed_by: "unsigned-here".to_string(),
            committed_at: 99,
            signer_public_key: String::new(),
            signature: String::new(),
        };
        let bytes = join_request_reject_signable_bytes(&commit, "req-1", "ab");
        let mut want = b"x0x.group.join-request-reject.v1".to_vec();
        want.extend_from_slice(&[2, 0, 0, 0]);
        want.extend_from_slice(b"g1");
        want.extend_from_slice(&[2, 1, 0, 0, 0, 0, 0, 0]);
        want.extend_from_slice(&[4, 0, 0, 0]);
        want.extend_from_slice(b"5a5a");
        want.extend_from_slice(&[5, 0, 0, 0]);
        want.extend_from_slice(b"req-1");
        want.extend_from_slice(&[2, 0, 0, 0]);
        want.extend_from_slice(b"ab");
        assert_eq!(bytes, want);
        assert_eq!(
            hex::encode(&bytes),
            concat!(
                "7830782e67726f75702e6a6f696e2d726571756573742d72656a6563742e7631",
                "0200000067310201000000000000",
                "0400000035613561",
                "050000007265712d31",
                "020000006162",
            )
        );
    }

    #[test]
    fn join_request_reject_binding_names_one_request() {
        let signer = AgentKeypair::generate().expect("signer");
        let other = AgentKeypair::generate().expect("other");
        let commit = reject_commit(&signer);
        let binding = sign_join_request_reject(&commit, "req-1", "requester", &signer)
            .expect("the commit signer signs");
        assert_eq!(
            verify_join_request_reject(&commit, "req-1", "requester", &binding),
            Ok(())
        );
        let refused = |commit: &GroupStateCommit, request: &str, requester: &str, sig: &str| {
            matches!(
                verify_join_request_reject(commit, request, requester, sig),
                Err(ApplyError::InvalidSignature(_))
            )
        };
        assert!(refused(&commit, "req-2", "requester", &binding));
        assert!(refused(&commit, "req-1", "another", &binding));
        assert!(refused(&commit, "req-1", "requester", "not hex"));
        assert!(refused(&commit, "req-1", "requester", ""));
        let mut later = commit.clone();
        later.revision += 1;
        assert!(refused(&later, "req-1", "requester", &binding));
        let mut other_head = commit.clone();
        other_head.state_hash = "ee".repeat(32);
        assert!(refused(&other_head, "req-1", "requester", &binding));
        let mut other_group = commit.clone();
        other_group.group_id = "g2".to_string();
        assert!(refused(&other_group, "req-1", "requester", &binding));
        assert!(sign_join_request_reject(&commit, "req-1", "requester", &other).is_err());
        let mut as_other = commit.clone();
        as_other.signer_public_key = hex::encode(other.public_key().as_bytes());
        let forged = sign_join_request_reject(&as_other, "req-1", "requester", &other)
            .expect("the other key signs its own claim");
        assert!(refused(&commit, "req-1", "requester", &forged));
    }
}
