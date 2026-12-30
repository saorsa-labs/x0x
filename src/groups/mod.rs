//! High-level group management for x0x.
//!
//! A Group ties together:
//! - An MLS group (encryption, membership)
//! - A KvStore (group metadata, display names, settings)
//! - Gossip topics (chat rooms, notifications)
//! - CRDT task lists (kanban boards)
//! - A [`GroupPolicy`](crate::groups::policy::GroupPolicy) that governs discovery/admission/read/write
//!
//! Groups are the primary collaboration primitive for agents and humans.

pub mod aad;
pub mod card;
pub mod cert_rebind;
pub mod crypto_exclusion;
pub mod diagnostics;
pub mod directory;
pub mod discovery;
pub mod eviction;
pub mod invite;
pub mod join_outcome;
pub mod kem_envelope;
pub mod key_republish;
pub mod kv_context;
pub mod member;
pub mod owner_cert;
pub mod owner_mandate;
pub mod owner_recovery;
pub mod policy;
pub mod public_message;
pub mod recovery;
pub mod request;
pub mod state_commit;
pub mod wire_v4;

use crate::identity::{AgentId, AgentKeypair};
use crate::mls::SecureGroupPlane;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

pub use self::diagnostics::{
    CausalGauges, GroupCounters, GroupDiagnostic, GroupsDiagnostics, GroupsDiagnosticsSnapshot,
};
pub use self::directory::{
    CachedCardTrust, CardDelegation, CardRefusal, CardReplacement, CardVerdict, DelegationContext,
    DelegationFailure, DelegationFloorEntry, DelegationFloorRegister, GroupCard,
    CARD_DELEGATION_DOMAIN, CARD_DELEGATION_VERSION, DEFAULT_DELEGATION_VALIDITY_MS,
    DEFAULT_FLOOR_REGISTER_PER_OWNER_CAP, DEFAULT_FLOOR_REGISTER_UNPINNED_CAP,
    FLOOR_REGISTER_TTL_MS, MAX_CLOCK_SKEW_MS, MAX_DELEGATION_VALIDITY_MS,
};
pub use self::discovery::{
    card_matches_shard, may_publish_to_public_shards, name_words, normalize_tag, shard_of,
    shards_for_public, topic_for, DigestEntry, DirectoryMessage, DirectoryShardCache,
    ListedToContactsCard, ListedToContactsDigest, ListedToContactsPull, ShardKind,
    SubscriptionRecord, SubscriptionSet, DEFAULT_MAX_CARDS_PER_SIGNER_PER_SHARD,
    DEFAULT_MAX_ENTRIES_PER_SHARD, DEFAULT_MAX_SUBSCRIPTIONS, DIRECTORY_TOPIC_PREFIX,
    MAX_DIGEST_ENTRIES, MAX_NAME_WORDS, MAX_PULL_GROUP_IDS, MAX_TAGS_PER_GROUP, SHARD_COUNT,
};
pub use self::kv_context::{
    GssKvSecureContext, PublicGroupKvContext, TreeKemKvAuthorizationContext,
};
pub use self::member::{GroupMember, GroupMemberState, GroupRole};
pub use self::owner_cert::{
    failing_active_members, verify_owner_certified_member, OwnerCertEvidence, OwnerCertFailure,
};
pub use self::owner_mandate::{
    mandate_grace_window_ms, MandateCapabilityState, OwnerMandate, OwnerMandateError,
    OWNER_MANDATE_VERSION,
};
pub use self::policy::{
    GroupAdmission, GroupConfidentiality, GroupDiscoverability, GroupPolicy, GroupPolicyPreset,
    GroupPolicySummary, GroupReadAccess, GroupWriteAccess,
};
pub use self::public_message::{
    parse_rider_delegation, parse_rider_delegation_any, parse_rider_delegation_v2,
    parse_rider_delegation_v3, public_topic_for, rider_delegation_bytes, rider_delegation_v2_bytes,
    rider_mls_attribution_bytes, sign_rider_delegation, sign_rider_delegation_v2,
    validate_public_message, validate_public_message_with_revocations, verify_rider_provenance,
    GroupPublicMessage, GroupPublicMessageKind, IngestError as PublicMessageIngestError,
    PublicIngestContext, RiderDelegation, RiderDelegationClaim, RiderDelegationV2Claim,
    RiderDelegationV3Claim, RiderProvenance, RiderStoreClaim, MAX_PUBLIC_MESSAGE_BYTES,
    PUBLIC_GROUP_TOPIC_PREFIX, PUBLIC_MESSAGE_DOMAIN, RIDER_DELEGATION_DOMAIN,
    RIDER_DELEGATION_V2_DOMAIN, RIDER_DELEGATION_V3_DOMAIN, RIDER_MLS_ATTRIBUTION_DOMAIN,
};
pub use self::request::{JoinRequest, JoinRequestStatus};
pub use self::state_commit::{
    compute_policy_hash, compute_public_meta_hash, compute_roster_root, compute_state_hash,
    enforce_last_admin_invariant, roster_projection, roster_root_of_projection, ActionKind,
    ApplyContext, ApplyError, GroupGenesis, GroupPublicMeta, GroupStateCommit, RetainedCommit,
    RosterMemberSnapshot, CARD_SIGNATURE_DOMAIN, DEFAULT_CARD_TTL_SECS, EVENT_SIGNATURE_DOMAIN,
    STATE_COMMIT_DOMAIN,
};
pub use self::wire_v4::{
    GroupCertFetchResponseV4, GroupWireV4Error, GROUP_CARD_V4_PREFIX,
    GROUP_CERT_FETCH_RESPONSE_V4_PREFIX, GROUP_PUBLIC_MESSAGE_V4_PREFIX, GROUP_WIRE_V4_VERSION,
    MAX_GROUP_CERT_FETCH_V4_DECOMPRESSED_BYTES,
};

fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Local provenance of a delegated authority seeded into a non-member stub
/// from a verified delegated [`GroupCard`]. Re-checked at event time against
/// `(now, RevocationSet, effective floor)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StubDelegatedAuthority {
    pub delegate_agent_id: String,
    pub granted_at_revision: u64,
    pub expires_at: u64,
}

/// #468 A5: provenance of an invite-derived group seat — which base the
/// stub adopted, when (if ever) the local roster seat landed, and the
/// FIRST complete authenticated fork evidence observed afterwards.
/// Strictly LOCAL diagnostic state: outside `compute_state_hash` (the
/// hash's inputs are explicit), STRIPPED from every outbound bootstrap
/// snapshot, and non-empty lineage on an INBOUND bootstrap is rejected.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteLineage {
    /// The base revision the invite committed to.
    pub base_revision: u64,
    /// The base state hash the invite committed to.
    pub base_hash: String,
    /// Roster root over the invite's projection at the base revision.
    pub base_roster_root: String,
    /// #1797: the invite's roster projection at the base revision, kept
    /// when it re-derives `base_roster_root`. A joiner retains the links
    /// its inviter serves, not the base link, so this is the only record
    /// of who was an admin at the base. Fork evidence reads it for a
    /// conflicting commit that chains directly from the base. Empty on
    /// older records and when the projection was not available.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub base_roster: BTreeMap<String, state_commit::RosterMemberSnapshot>,
    /// Revision at which THIS daemon's own seat landed (`None` = pending:
    /// the stub exists but the seat has not been observed yet).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seated_at_revision: Option<u64>,
    /// Tier-1: the seat was corroborated by a verified owner head
    /// attestation (across-gap adoption under an OwnerCertified policy).
    #[serde(default)]
    pub corroborated: bool,
    /// First COMPLETE authenticated fork evidence (#468): an alternate
    /// commit at a retained revision, signature-verified, committed by an
    /// active admin in the retained base roster. Deduplicated by
    /// `(revision, state_hash, committed_by)`; first evidence wins.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fork_evidence: Option<ForkEvidence>,
    /// Non-gating audit of served join chains refused without fork evidence:
    /// either the owner attested the exact terminal (a stale-base gap), or
    /// only a v1 parent attestation was available (an ambiguous terminal).
    /// Visible through `GET /groups/:id` → `invite_lineage`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchored_gap_refusal: Option<AnchoredGapRefusal>,
}

/// The latest owner-attestation gap refusal plus a running count
/// (see [`InviteLineage::anchored_gap_refusal`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchoredGapRefusal {
    /// Why the chain was exempted from fork evidence.
    pub reason: String,
    /// Revision of the attested head (the terminal's parent).
    pub head_revision: u64,
    /// State hash of the attested head.
    pub head_state_hash: String,
    /// Revision of the refused terminal commit.
    pub terminal_revision: u64,
    /// State hash of the refused terminal commit.
    pub terminal_state_hash: String,
    /// The admin that committed the terminal (hex agent id).
    pub committed_by: String,
    /// Total refusals recorded on this lineage, across reasons.
    pub occurrences: u64,
    /// Local time of the first recorded refusal (unix ms).
    pub first_observed_at_ms: u64,
    /// Local time of the latest recorded refusal (unix ms).
    pub last_observed_at_ms: u64,
    /// #846: the per-step state-hash sequence the owner attestation
    /// covers — every intervening link of the validated chain in order,
    /// ending with the terminal's own state hash. Each catch-up page must
    /// match the NEXT expected hash in this sequence before anything is
    /// adopted, so adoption stays inside what the owner attested while
    /// multi-commit gaps still converge page by page. Empty on older
    /// persisted records: the gate still ARMS on them and then refuses
    /// EVERY page (fail-closed — an attestation whose steps were never
    /// recorded admits nothing) until the record retires.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attested_chain_hashes: Vec<String>,
    /// First authenticated evidence and count for each reason. A later
    /// refusal cannot overwrite the first terminal or committer recorded
    /// for another reason. Empty on older persisted records.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub by_reason: BTreeMap<String, GapRefusalReasonAudit>,
}

/// Durable first-seen evidence for one non-gating gap-refusal reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GapRefusalReasonAudit {
    pub first_head_revision: u64,
    pub first_head_state_hash: String,
    pub first_terminal_revision: u64,
    pub first_terminal_state_hash: String,
    pub first_committed_by: String,
    pub occurrences: u64,
    pub first_observed_at_ms: u64,
    pub last_observed_at_ms: u64,
}

/// One authenticated fork-evidence record (#468 A5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForkEvidence {
    /// Revision the alternate commit claims.
    pub revision: u64,
    /// Its (different) state hash.
    pub state_hash: String,
    /// The admin that committed it (hex agent id).
    pub committed_by: String,
    /// Local observation time (unix ms).
    pub observed_at_ms: u64,
}

/// #469 E3: where an invite was minted. Card links are REUSED on
/// subsequent card reads (their exact `signed_link` is stored so the
/// identical token is returned); explicit mints are never republished.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum InviteOrigin {
    /// `POST /groups/:id/invite` — never appears on cards. Also the
    /// serde default for pre-#469 records.
    #[default]
    Explicit,
    /// Auto-minted by `GET /agent/card?include_groups=true`.
    Card,
    /// A variant this node does not know, sent by a newer peer (#1604).
    /// Decoding never fails on it; every consumer treats it fail-closed,
    /// and it is never encoded (so never signed, re-gossiped or stored).
    #[serde(other, skip_serializing)]
    Unknown,
}

/// #469 E3: hard cap on unconsumed + unexpired issued-invite records per
/// group; minting refuses with `invite_cap_reached` at the cap (after
/// pruning consumed/expired records).
pub const MAX_LIVE_ISSUED_INVITES_PER_GROUP: usize = 256;

/// Locally-issued invite record used to authenticate joiner-authored
/// `MemberJoined` requests at the original inviter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuedInviteRecord {
    /// Unix seconds when the invite was minted.
    #[serde(default)]
    pub created_at_secs: u64,
    /// Unix seconds after which the invite is no longer accepted. `0` means
    /// no expiry, matching [`invite::SignedInvite`].
    #[serde(default)]
    pub expires_at_secs: u64,
    /// Maximum role this invite may grant. Invite-join v1 uses `Member`.
    #[serde(default = "default_invite_max_role")]
    pub max_role: GroupRole,
    /// Agent that consumed this one-time invite, if any.
    #[serde(default)]
    pub consumed_by: Option<String>,
    /// Unix milliseconds when the invite was consumed locally.
    #[serde(default)]
    pub consumed_at_ms: Option<u64>,
    /// #469 A4: the agent this invite was addressed to, when minted for a
    /// specific joiner. The authority compares it with
    /// `MemberJoined.member_agent_id` BEFORE consuming the secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intended_joiner: Option<String>,
    /// #469 E3: mint surface this record came from.
    #[serde(default)]
    pub origin: InviteOrigin,
    /// #469 E3: the exact signed link for Card-origin records, so card
    /// reads return the identical token instead of re-minting. Explicit
    /// mints store None and are never republished.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_link: Option<String>,
    /// #646 (D95): the roster root a v6 (content-addressed) invite signed
    /// at mint. The base-roster fetch serves EXACTLY this root to this
    /// invite's holder and nothing else — a pre-member gets no other kind
    /// and no other root. `None` on v4 records (nothing is served).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_roster_root: Option<String>,
}

fn default_invite_max_role() -> GroupRole {
    GroupRole::Member
}

/// ADR-0037 placement placeholder for Home members (ADR-0038 WP5).
///
/// An ABSENT entry in [`HomeMetadata::placements`] means `Pinned`. The
/// real placement model + roaming move protocol land with the ADR-0037
/// wave; this placeholder exists so the roaming guarantee (Home must
/// contain at least one Roaming agent) is observable now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum MemberPlacement {
    /// Bound to this machine (default).
    Pinned,
    /// Intended to follow the owner across machines (ADR-0037 roaming).
    Roaming,
    /// A variant this node does not know, sent by a newer peer (#1604).
    /// Decoding never fails on it; every consumer treats it fail-closed,
    /// and it is never encoded (so never signed, re-gossiped or stored).
    #[serde(other, skip_serializing)]
    Unknown,
}

/// ADR-0038 Home metadata — carried by the auto-provisioned personal
/// space (`GroupInfo::home`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HomeMetadata {
    /// Agent hex of the owner's designated PRIMARY agent — the founding
    /// member whose certificate binds it to the owner `UserId`. The owner
    /// participates in Home through this agent (GUI renders its panel with
    /// the "speaking as" chip).
    pub primary_agent: String,
    /// ADR-0037 placement placeholder per member (absent = Pinned).
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub placements: std::collections::BTreeMap<String, MemberPlacement>,
    /// Unix ms when this Home was provisioned.
    pub provisioned_at_ms: u64,
}

/// ADR-0064 (Guard A): forensic snapshot of the two competing terminal
/// commits at the moment a fork was observed — both conflicting commit
/// HEADERS (revision, parent, roster root, policy/meta hashes, signature)
/// and nothing else. Redaction is by construction: [`state_commit::GroupStateCommit`]
/// carries no TreeKEM state and no shared secrets, so nothing sensitive
/// can enter the snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForkSnapshot {
    /// The observing node's own terminal commit at evidence time.
    pub terminal_commit: state_commit::GroupStateCommit,
    /// The authenticated conflicting commit that triggered the evidence.
    pub conflicting_commit: state_commit::GroupStateCommit,
    /// ADR-0064 slice 4 (#472 decision 3): how the conflicting commit
    /// was classified against the retained log while no chain-fetch
    /// surface exists for full members:
    /// - `signer_only` — the signer was an ACTIVE ADMIN at the commit's
    ///   claimed parent (or the joiner's served chain validated through
    ///   the ancestor walk) but the owner anchor is unavailable; the
    ///   classification rests on the signer, never the full chain;
    /// - `unauthorized_signer` — the signer held a seat somewhere in the
    ///   retained history but NOT active-admin at the claimed parent
    ///   (e.g. an admin removed by the canonical commit the fork claims
    ///   to chain from, or a plain member signer).
    ///
    /// `None` = the pre-slice-4 unclassified shape (the claimed parent
    /// is not retained, so only the legacy revision−1 signer check
    /// ran). A serde-default STRING field, never a new enum variant
    /// (#451): old records decode as `None`, old binaries ignore it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classification: Option<String>,
}

/// ADR-0064 (Guard A): persistent per-node fork-quarantine marker. Set
/// only from fork evidence that passed the authenticated-candidate gate
/// (`evaluate_fork_evidence_candidate`); membership-gated routes refuse
/// with `fork_quarantined` (409) while it is set.
///
/// Two populations, distinguished by [`ForkQuarantine::no_anchor`]:
/// - **owner-axis** (OwnerCertified / Home, `no_anchor == false`) — clears
///   through an owner-anchored path (verified head attestation on
///   adoption, a mandate-carrying `MemberAdded` that verifies, or a local
///   owner-certified seal), never by a contested branch's own commits;
/// - **ordinary / non-owner-axis** (ADR-0066 §2, `no_anchor == true`) —
///   there is no anchor to wait for, so NO commit on ANY ancestry ever
///   clears it: the only exit is the manual
///   `POST /groups/:id/quarantine/clear`. Every owner-anchored clear arm
///   therefore consults
///   [`ForkQuarantine::owner_anchored_clear_permitted`] and declines.
///
/// Persistence: a serde-default `GroupInfo` field — old v0.41.4 binaries
/// ignore the unknown field (JSON, not bincode; no wire enum grows a
/// variant, see #451). Local-only: stripped from outbound signed-public
/// bootstrap snapshots and rejected inbound, exactly like
/// [`InviteLineage`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForkQuarantine {
    /// Revision the conflicting (evidenced) commit claims.
    pub revision: u64,
    /// The conflicting commit's state hash.
    pub state_hash: String,
    /// The admin that committed it (hex agent id).
    pub committed_by: String,
    /// Local observation time (unix ms).
    pub observed_at_ms: u64,
    /// Forensic snapshot of both competing commit headers.
    pub snapshot: ForkSnapshot,
    /// True when the marker can never auto-clear: the group's policy has
    /// no owner axis, so there is no anchor any commit could carry
    /// (ADR-0066 §2 — manual clear only). `#[serde(default)]` so a marker
    /// persisted before ADR-0066 (which never set the field) decodes as
    /// `false`, i.e. as the owner-axis marker it was.
    #[serde(default)]
    pub no_anchor: bool,
}

impl ForkQuarantine {
    /// ADR-0066 §2: may an owner-anchored advance to `revision` clear this
    /// marker? Both fences, in one predicate so the three owner-anchored
    /// clear arms cannot drift:
    ///
    /// - a `no_anchor` marker is NEVER cleared by a commit, of any
    ///   revision, on any ancestry — extending the marker to ordinary
    ///   groups without this test would hand them an automatic clear and
    ///   silently contradict the manual-only rule;
    /// - the anchored revision must be STRICTLY greater than the evidenced
    ///   one (ADR-0064 r2), so a same-revision sibling — the contested
    ///   branch itself — can never buy a clear.
    ///
    /// This is a *clear* predicate only. The retry-rollback of a
    /// non-durable install is NOT a clear and deliberately does not
    /// consult it (ADR-0066 §2 table): gating an undo would strand a
    /// marker whose evidence was retracted, turning a transient persist
    /// failure into an unclearable quarantine.
    #[must_use]
    pub fn owner_anchored_clear_permitted(&self, revision: u64) -> bool {
        !self.no_anchor && revision > self.revision
    }
}

/// ADR-0067: which marker a group carries, as an identity.
///
/// The five fields that say *which fork observation* installed this marker.
/// [`ForkQuarantine::snapshot`] is deliberately excluded: it is forensic
/// detail derived from the same evidence, so it cannot differ between two
/// markers whose identity fields agree, and carrying it would make every
/// token clone a deep copy of two commit headers for no decision value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForkQuarantineIdentity {
    revision: u64,
    state_hash: String,
    committed_by: String,
    observed_at_ms: u64,
    no_anchor: bool,
}

impl ForkQuarantineIdentity {
    fn from_marker(marker: &ForkQuarantine) -> Self {
        let ForkQuarantine {
            revision,
            state_hash,
            committed_by,
            observed_at_ms,
            snapshot: _,
            no_anchor,
        } = marker;
        Self {
            revision: *revision,
            state_hash: state_hash.clone(),
            committed_by: committed_by.clone(),
            observed_at_ms: *observed_at_ms,
            no_anchor: *no_anchor,
        }
    }

    /// The evidenced revision this marker names.
    #[must_use]
    pub fn revision(&self) -> u64 {
        self.revision
    }
}

/// ADR-0067: the lifecycle epoch token, captured at an authorization check
/// and re-validated inside the critical section that performs the
/// irreversible act.
///
/// So the token is DERIVED from the live record on demand:
/// `(state_revision, marker identity)`. Nothing is stored, so nothing can go
/// stale, and every lifecycle event is visible without a hook at its site:
///
/// - install — `None` → `Some(identity)`;
/// - clear — `Some(identity)` → `None`;
/// - revision advance — `Some(a)` → `Some(b)`;
/// - roster/lifecycle advance with no marker change — `state_revision` moves.
///
/// **Accepted weakness (ADR-0067 Consequences).** This is an identity, not a
/// clock: it answers "same or different", never "newer". ABA is possible
/// only if a byte-identical marker identity recurs while `state_revision`
/// returns to its captured value within one operation's window — which needs
/// an active coincidence, where a counter needs only a forgotten line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LifecycleEpochToken {
    state_revision: u64,
    marker: Option<ForkQuarantineIdentity>,
}

impl LifecycleEpochToken {
    /// The state-commit revision this token was captured at. For a group
    /// holding alias spellings this is the order-independent fold of every
    /// spelling's revision (see [`Self::spanning_aliases`]), not one
    /// spelling's raw value.
    #[must_use]
    pub fn state_revision(&self) -> u64 {
        self.state_revision
    }

    /// #732 r8 — aggregate alias spellings into one group-wide identity.
    ///
    /// A single token is returned unchanged. For two or more spellings every
    /// revision contributes `mix_state_revision(revision)` exactly once to a
    /// wrapping sum. That makes the multi-spelling result symmetric: moving
    /// the same records between alias keys cannot change the token, while an
    /// advance of a lagging spelling still moves it (unlike a `max` fold).
    /// Distinct revision multisets collide only on an exact 64-bit
    /// compensating coincidence, the ABA class this token already documents.
    ///
    /// `marker` keeps the first present identity. The caller supplies tokens
    /// in sorted-key order, making this deterministic for a pre-invariant
    /// divergent record; under the containment invariant all markers agree.
    #[must_use]
    pub fn spanning_aliases(tokens: impl IntoIterator<Item = Self>) -> Option<Self> {
        let mut tokens = tokens.into_iter();
        let first = tokens.next()?;
        let Some(second) = tokens.next() else {
            return Some(first);
        };
        let mut state_revision = mix_state_revision(first.state_revision)
            .wrapping_add(mix_state_revision(second.state_revision));
        let mut marker = first.marker.or(second.marker);
        for token in tokens {
            state_revision = state_revision.wrapping_add(mix_state_revision(token.state_revision));
            marker = marker.or(token.marker);
        }
        Some(Self {
            state_revision,
            marker,
        })
    }
}

/// splitmix64's finalizer, so structurally adjacent revisions (4 and 5)
/// cannot compensate each other the way raw addition would (`4 + 9 == 5 + 8`
/// would mask a real advance behind a rollback).
fn mix_state_revision(revision: u64) -> u64 {
    let mut mixed = revision.wrapping_add(0x9E37_79B9_7F4A_7C15);
    mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    mixed ^ (mixed >> 31)
}

impl LifecycleEpochToken {
    /// The marker identity this token was captured with, if the group
    /// carried one.
    #[must_use]
    pub fn marker(&self) -> Option<&ForkQuarantineIdentity> {
        self.marker.as_ref()
    }

    /// Was the group fork-quarantined when this token was captured?
    #[must_use]
    pub fn is_fork_quarantined(&self) -> bool {
        self.marker.is_some()
    }

    /// Do these two tokens describe the same quarantine marker, ignoring
    /// `state_revision`?
    ///
    /// **Use `==` unless you can justify this instead.** The full token is
    /// the default comparison; this partial one exists for the single site
    /// whose whole purpose is to persist an ADVANCED state — the TreeKEM
    /// roster+snapshot atomic persist — where the captured and live
    /// revisions are *expected* to differ and a full comparison would refuse
    /// every legitimate write. Naming the weaker comparison keeps it from
    /// being mistaken for the full one in review.
    #[must_use]
    pub fn same_marker(&self, other: &Self) -> bool {
        self.marker == other.marker
    }
}

/// Metadata for a group.
///
/// Persisted as JSON. The legacy v1 layout used a flat `members: BTreeSet`
/// plus a parallel `display_names: HashMap`. The v2 layout uses a structured
/// `members_v2: BTreeMap<String, GroupMember>`. For migration, the v1 fields
/// are deserialised (`#[serde(default)]`) but never written back
/// (`skip_serializing`). Call [`GroupInfo::migrate_from_v1`] at load time to
/// fold any v1 data into v2.
/// #470: FULL record equality — derived over EVERY field, including the
/// `#[serde(skip)]`/local-only ones (`owner_cert_reverify_required`,
/// `issued_invite_secrets`, `issued_invites`, Home metadata, commit log,
/// and the ADR-0064 `fork_quarantine` marker).
/// The compare-and-restore rollback in
/// `persist_named_groups_mutation_unlocked` uses this to decide whether a
/// concurrent writer touched a key; any subset equality would call a
/// concurrently changed record "unchanged" and clobber it (the original
/// #470 failure).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GroupInfo {
    #[serde(default, skip_serializing)]
    pub members: BTreeSet<String>,
    #[serde(default, skip_serializing)]
    pub display_names: HashMap<String, String>,
    #[serde(default, skip_serializing)]
    pub membership_revision: u64,

    pub name: String,
    pub description: String,
    pub creator: AgentId,
    pub created_at: u64,
    #[serde(default)]
    pub updated_at: u64,
    pub mls_group_id: String,
    pub metadata_topic: String,
    pub chat_topic_prefix: String,

    #[serde(default)]
    pub policy: GroupPolicy,
    #[serde(default)]
    pub policy_revision: u64,
    #[serde(default)]
    pub roster_revision: u64,
    #[serde(default)]
    pub members_v2: BTreeMap<String, GroupMember>,
    #[serde(default)]
    pub join_requests: BTreeMap<String, JoinRequest>,
    #[serde(default)]
    pub discovery_card_topic: Option<String>,

    // The shared secret is a symmetric key sent in welcomes, not TreeKEM:
    // rekey-on-ban, but no forward secrecy within an epoch.
    /// 32-byte random secret for MlsEncrypted groups. None for SignedPublic or
    /// for stub entries created via card import (importer isn't a member yet).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_secret: Option<Vec<u8>>,
    /// Monotonic epoch for the shared secret. Incremented on rekey (ban/remove).
    #[serde(default)]
    pub secret_epoch: u64,
    /// Which secure-group crypto plane this group runs on (ADR-0012).
    /// Defaults to [`SecureGroupPlane::Gss`] when absent so every
    /// already-persisted group — all created before TreeKEM existed — is
    /// correctly grandfathered onto the legacy GSS plane. New `MlsEncrypted`
    /// groups are created on [`SecureGroupPlane::TreeKem`] (set explicitly at
    /// creation time, not by this default).
    #[serde(default = "secure_plane_legacy_default")]
    pub secure_plane: SecureGroupPlane,

    /// Stable genesis record — establishes the group's permanent `group_id`.
    /// Reconstructed from `mls_group_id` + creator + created_at when
    /// migrating pre-D.3 blobs (see [`GroupInfo::migrate_from_v1`]).
    #[serde(default)]
    pub genesis: Option<state_commit::GroupGenesis>,
    /// Monotonic revision of the signed state-commit chain. 0 = genesis
    /// (no authority-signed commits yet); bumped on every accepted event.
    #[serde(default)]
    pub state_revision: u64,
    /// Current `state_hash` — commitment to (group_id, revision, prev_hash,
    /// roster_root, policy_hash, public_meta_hash, security_binding,
    /// withdrawn). Recomputed by `recompute_state_hash()` after every
    /// mutation.
    #[serde(default)]
    pub state_hash: String,
    /// Previous `state_hash` so receivers can verify chain linking. None
    /// at genesis.
    #[serde(default)]
    pub prev_state_hash: Option<String>,
    /// Current security binding — for `MlsEncrypted` groups, a string of
    /// the form `"gss:epoch=N"` so roster/policy/epoch changes cannot
    /// silently drift apart. `None` for `SignedPublic`.
    #[serde(default)]
    pub security_binding: Option<String>,
    /// Optional tags for public discovery (Phase C.2 will hash these into
    /// shard topics). Only meaningful for `PublicDirectory` groups.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Optional avatar URL for public cards.
    #[serde(default)]
    pub avatar_url: Option<String>,
    /// Optional banner URL for public cards.
    #[serde(default)]
    pub banner_url: Option<String>,
    /// Withdrawal/hidden supersession marker. Once set by a higher-revision
    /// signed commit, no further non-withdrawal actions may apply and
    /// subsequent public cards must carry the withdrawal flag.
    #[serde(default)]
    pub withdrawn: bool,
    /// ADR-0038 (review finding 6): set at restore-from-disk for
    /// OwnerCertified groups; secure operations refuse with a typed error
    /// until an evidence-bearing seal (`POST /groups/:id/state/seal` or any
    /// OwnerCertified-aware commit path) has re-verified the restored
    /// roster. Transient — never serialized.
    #[serde(skip)]
    pub owner_cert_reverify_required: bool,
    /// ADR-0038 Home metadata: present iff this group is the install's
    /// auto-provisioned personal space. `primary_agent` is the owner's
    /// designated participating agent (the founding member at provisioning
    /// — the provisioning commit is signed by that owner-certified agent).
    /// `placements` is the ADR-0037 PLACEHOLDER — an absent member key
    /// means `Pinned`; the real placement/move protocol lands with the
    /// ADR-0037 wave.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub home: Option<HomeMetadata>,

    /// #468 A5: invite-derived provenance for this group's local seat.
    /// `None` on every group not joined (or created) via invite; strictly
    /// local (see [`InviteLineage`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invite_lineage: Option<InviteLineage>,
    /// ADR-0064 (Guard A): persistent fork-quarantine marker. Strictly
    /// local (stripped/rejected on bootstrap snapshots); participates in
    /// the #470 full-record equality. See [`ForkQuarantine`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fork_quarantine: Option<ForkQuarantine>,
    /// ADR-0064 (§1b): per-AUTHORITY-AGENT mandate-capability map for
    /// owner-axis groups. An absent entry is the `Unknown` state (the
    /// keyless tier — never observed capability from that agent); a
    /// present entry records the first observation that proved the
    /// agent's install holds the owner USER key (a verified mandate or an
    /// owner-countersigned InviteV4). Strictly local like
    /// [`InviteLineage`] (stripped outbound / rejected inbound on
    /// bootstrap snapshots); participates in the #470 full-record
    /// equality. Slice 2 records only — no grace/`Refusing` derivation.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub mandate_capability: BTreeMap<String, owner_mandate::MandateCapabilityState>,
    /// #1650 (ADR 0110 §4a): certificates displaced by an applied
    /// `CertificateRebindV1` or an installed SignedPublic catch-up head,
    /// keyed by the displaced certificate's BLAKE3 digest — the digest
    /// the parent roster signed. Local evidence retention: a node that
    /// applied one sibling rebind keeps the parent certificate it
    /// displaced, so a later competing sibling on the same parent stays
    /// fully verifiable and records as fork evidence instead of being
    /// refused with `rebind_certificate_evidence_missing` that records
    /// nothing. Strictly in-memory on this record — never serialized
    /// with it, so neither legacy JSON format changes (ADR 0110 §5); the
    /// evidence persists only in the S4 sidecar
    /// `revocation-evictions.rdc` and never rides an outbound snapshot.
    /// Participates in the #470 full-record equality. See
    /// [`crate::groups::cert_rebind::install_certificate`].
    #[serde(skip)]
    pub displaced_certificates: BTreeMap<String, cert_rebind::RetainedCertificate>,

    /// Retained, applied state-commit history (issue #111, follow-up to
    /// ADR-0016). Each entry pairs a signed
    /// [`state_commit::GroupStateCommit`] with the roster projection it
    /// effected, so "what did the signed roster say at revision N" is
    /// answerable and independently verifiable long after the fact — the
    /// head-only chain fields above cannot do this. Appended by
    /// [`GroupInfo::seal_commit`] (local authorship),
    /// [`GroupInfo::finalize_applied_commit`] (peer non-terminal commits), and
    /// [`GroupInfo::finalize_applied_terminal_commit`] (peer terminal commits);
    /// it therefore captures every commit this daemon applied, from either
    /// path, with no per-call-site wiring. Bounded by [`COMMIT_LOG_CAP`]: past
    /// the cap the oldest entries are dropped and the loss is logged (never
    /// silent).
    /// History begins at the first retaining release and each daemon retains
    /// only the suffix it witnessed.
    #[serde(default)]
    pub commit_log: Vec<state_commit::RetainedCommit>,

    /// Legacy pre-v1.1 invite-secret set. Retained for JSON compatibility
    /// with already-persisted group blobs, but new admission checks use
    /// `issued_invites` so expiry, role cap, and one-time consumption can be
    /// enforced.
    #[serde(default)]
    pub issued_invite_secrets: HashSet<String>,
    /// Structured one-time invite records issued by this local node for this
    /// group. Populated by `POST /groups/:id/invite` and consumed by the
    /// original inviter when accepting a joiner-authored `MemberJoined`
    /// request. Third-party receivers do not apply `MemberJoined` directly;
    /// they wait for the inviter's authority-signed `MemberAdded` commit.
    #[serde(default)]
    pub issued_invites: HashMap<String, IssuedInviteRecord>,

    /// Local-only owner-signed card delegation held by a non-owner admin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub card_delegation: Option<CardDelegation>,
    /// Local-only owner-side minimum `granted_at_revision` carried on signed
    /// owner cards while `now_ms < delegation_floor_until`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegation_floor: Option<u64>,
    /// Local-only expiry (unix ms) until which owner cards carry
    /// `delegation_floor`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegation_floor_until: Option<u64>,
    /// Local-only watermark of the latest `expires_at` minted by this owner,
    /// persisted at every mint so restarts cannot lose `delegation_floor_until`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_minted_delegation_expires_at: Option<u64>,
    /// Local-only map of the owner's latest minted [`CardDelegation`] per
    /// normalised lowercase admin `agent_id`, driving <50% auto re-minting.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub minted_delegations: BTreeMap<String, CardDelegation>,
    /// Local-only provenance of the delegated authority seeded into a
    /// non-member stub, re-checked at event time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stub_delegated_authority: Option<StubDelegatedAuthority>,
}

/// Serde default for [`GroupInfo::secure_plane`]: groups persisted before the
/// field existed were all created on the legacy GSS plane, so a missing field
/// must deserialize to [`SecureGroupPlane::Gss`] (NOT the enum's own
/// `TreeKem` default) to avoid silently relabelling a grandfathered group as
/// FS/PCS-capable when it has no TreeKEM state.
fn secure_plane_legacy_default() -> SecureGroupPlane {
    SecureGroupPlane::Gss
}

/// Hard cap on retained state-commits per group (issue #111). Private-group
/// roster churn is low-frequency, so this bounds `named_groups.json` growth
/// while keeping a deep history. Past the cap the oldest entries are dropped
/// (checkpoint-and-truncate is deferred — see issue #111); the drop is logged
/// so history loss can never be silent.
pub const COMMIT_LOG_CAP: usize = 4096;

/// Exact ADR-0016 §3 REST error string for acts that would leave a live
/// group with zero active admins. Fixed verbatim by the Phase 1 spec.
pub const LAST_ADMIN_PRECHECK_ERROR: &str =
    "a group must always have at least one admin; make another member an admin first";

/// Exact ADR-0016 §3 REST error string for last-admin self-leave attempts.
/// Fixed verbatim by the Phase 1 spec.
pub const LAST_ADMIN_SELF_LEAVE_PRECHECK_ERROR: &str =
    "a group must always have at least one admin; make another member an admin before leaving";

/// Return the ADR-0016 last-admin REST pre-check error for a proposed
/// post-mutation group state.
///
/// Callers provide the same mutation they are about to author/apply; this
/// helper runs it on a clone and maps the shared invariant to the exact §3
/// user-facing string. It is a UX pre-check only — the authoritative guard
/// remains [`state_commit::enforce_last_admin_invariant`] at the commit
/// authoring/apply choke-points.
#[must_use]
pub fn last_admin_precheck_error(
    info: &GroupInfo,
    apply: impl FnOnce(&mut GroupInfo),
) -> Option<&'static str> {
    let mut proposed = info.clone();
    apply(&mut proposed);
    state_commit::enforce_last_admin_invariant(&proposed.members_v2, proposed.withdrawn)
        .err()
        .map(|_| LAST_ADMIN_PRECHECK_ERROR)
}

/// Exact REST error string for a sole-active-member self-leave that is
/// blocked only by pending join requests (#369 / PR #370 review item 1).
pub const PENDING_JOIN_BLOCKED_ERROR: &str = "resolve pending join requests before leaving";

/// Routing decision for a `DELETE /groups/:id` self-leave (#369).
///
/// Computed once per leave attempt from the live roster; both the REST route
/// and the TreeKEM leave helper consume this single predicate so the two
/// paths cannot drift (PR #370 review item 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaveDisposition {
    /// An active admin remains post-removal: plain self-leave proceeds.
    Proceed,
    /// The post-removal roster would have zero active admins (ADR-0016 §3
    /// 409; the invariant itself is untouched by #369).
    LastAdminBlocked,
    /// The leaver is the only active member but at least one join request is
    /// still Pending (`join_requests` status — the authoritative view; the
    /// roster's Pending entry is only a seeded mirror and KEM-less requests
    /// have none). Deleting now would destroy the group under the joiners,
    /// so the leave is refused until the requests are resolved
    /// (approve/reject them, then the leave becomes a `SoleMemberDelete`).
    PendingJoinBlocked,
    /// The leaver is the only member-in-being (exactly one non-terminal
    /// roster entry — Active or Pending) and no join request is pending: the
    /// self-leave IS a group deletion and routes to the terminal withdrawal
    /// flow.
    SoleMemberDelete,
}
/// True when `agent_hex` is the only non-terminal (`Active` or `Pending`)
/// roster entry — the sole member-in-being (#369).
///
/// Pending roster entries count: a seeded pending joiner is a member-in-being
/// whose in-flight admission a sole-member delete would destroy from under
/// them (PR #370 review item 1). Removed and Banned entries are retained for
/// audit and never count. NOTE: the authoritative pending view for the leave
/// routing is [`GroupInfo::has_pending_join_request`] (`join_requests`
/// status), because KEM-less requests seed no roster entry and reject/cancel
/// historical bugs could leave stale ones behind.
#[must_use]
pub fn sole_member_in_being(members: &BTreeMap<String, GroupMember>, agent_hex: &str) -> bool {
    let mut non_terminal = 0;
    let mut hit = false;
    for (key, m) in members {
        if matches!(
            m.state,
            GroupMemberState::Active | GroupMemberState::Pending
        ) {
            non_terminal += 1;
            hit = hit || key.eq_ignore_ascii_case(agent_hex);
        }
    }
    non_terminal == 1 && hit && resolve_member_key_in(members, agent_hex).is_some()
}

/// Resolve a unique member map key by ASCII case-insensitive match.
/// A `Removed` leftover does not shadow a live or banned row.
/// Returns `None` when absent or when duplicate non-removed (or all-removed)
/// case variants exist.
pub(crate) fn resolve_member_key_in<'a>(
    members: &'a BTreeMap<String, GroupMember>,
    agent_id_hex: &str,
) -> Option<&'a str> {
    let mut live_or_banned = members
        .iter()
        .filter(|(key, m)| key.eq_ignore_ascii_case(agent_id_hex) && !m.is_removed());
    if let Some((key, _)) = live_or_banned.next() {
        if live_or_banned.next().is_some() {
            return None;
        }
        return Some(key.as_str());
    }
    let mut removed = members
        .keys()
        .filter(|key| key.eq_ignore_ascii_case(agent_id_hex));
    let key = removed.next()?;
    if removed.next().is_some() {
        return None;
    }
    Some(key.as_str())
}

/// #1578 rc11 (Claude blocking 1, audit): [`sole_member_in_being`]
/// skipping the local join's key-only marker rows
/// (`GroupInfo::join_seat_key_marker_only`) — exactly main's count,
/// where the joiner holds no roster row before its `MemberAdded`
/// lands. A marker row must neither make its joiner the sole
/// member-in-being nor inflate the count and hide a real one (a real
/// sole member's terminal exit must not turn into a refusal because
/// the joiner's stub also carries its own key marker). The marker set
/// is precomputed (`ApplyContext` has no `GroupInfo`), so
/// `state_commit`'s authority check shares this one definition.
#[must_use]
pub fn sole_member_in_being_excluding_join_markers(
    members: &BTreeMap<String, GroupMember>,
    agent_hex: &str,
    join_marker_agents: &BTreeSet<String>,
) -> bool {
    let mut non_terminal = 0;
    let mut hit = false;
    for (key, m) in members {
        if join_marker_agents
            .iter()
            .any(|marker| marker.eq_ignore_ascii_case(key))
        {
            continue;
        }
        if matches!(
            m.state,
            GroupMemberState::Active | GroupMemberState::Pending
        ) {
            non_terminal += 1;
            hit = hit || key.eq_ignore_ascii_case(agent_hex);
        }
    }
    non_terminal == 1 && hit && resolve_member_key_in(members, agent_hex).is_some()
}

/// The single self-leave routing predicate (#369): classify `leaver_hex`'s
/// DELETE against the live roster and join-request view.
#[must_use]
pub fn leave_disposition(info: &GroupInfo, leaver_hex: &str) -> LeaveDisposition {
    // `join_requests` is the authority for a pending joiner: a KEM-less
    // request seeds no roster row, and reject/cancel clear the roster mirror.
    let has_pending_request = info.has_pending_join_request();
    if !has_pending_request && info.sole_member_in_being_excluding_join_markers(leaver_hex) {
        return LeaveDisposition::SoleMemberDelete;
    }
    let mut proposed = info.clone();
    proposed.remove_member(leaver_hex, None);
    if state_commit::enforce_last_admin_invariant(&proposed.members_v2, proposed.withdrawn).is_ok()
    {
        return LeaveDisposition::Proceed;
    }
    let leaver_is_only_active =
        info.has_active_member(leaver_hex) && info.active_member_count() == 1;
    if leaver_is_only_active && has_pending_request {
        return LeaveDisposition::PendingJoinBlocked;
    }
    LeaveDisposition::LastAdminBlocked
}

/// Invite-auth #468/#469 (design v5 D2): why
/// [`GroupInfo::set_member_certificate`] refused to install certificate
/// bytes. Refusal leaves the roster entry untouched — the caller keeps the
/// committed state and must resolve the conflict out-of-band.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetMemberCertificateError {
    /// The member entry carries a committed `certificate_digest` (part of
    /// the signed roster root) and the incoming bytes hash to a DIFFERENT
    /// digest. Installing them would silently rewrite committed state under
    /// the chain, so the install is rejected; the seat stays as-is
    /// (digest-only members remain `DigestPending`).
    CertificateDigestMismatch,
}

impl std::fmt::Display for SetMemberCertificateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CertificateDigestMismatch => {
                f.write_str("certificate digest does not match the committed roster digest")
            }
        }
    }
}
impl GroupInfo {
    /// ADR-0067: this group's lifecycle epoch token, derived from the live
    /// record.
    ///
    /// Capture this at an authorization check and re-validate it inside the
    /// critical section that performs the irreversible act — see
    /// [`LifecycleEpochToken`] for why it is derived rather than counted.
    /// Cheap: two `u64`s and (only when quarantined) two small `String`
    /// clones, with the forensic snapshot deliberately not copied.
    #[must_use]
    pub fn lifecycle_epoch_token(&self) -> LifecycleEpochToken {
        LifecycleEpochToken {
            state_revision: self.state_revision,
            marker: self
                .fork_quarantine
                .as_ref()
                .map(ForkQuarantineIdentity::from_marker),
        }
    }

    /// ADR-0064 (Guard A): whether this node currently refuses
    /// membership-gated routes for the group because authenticated fork
    /// evidence is outstanding. ADR-0066 §2: true for ordinary groups too
    /// (the marker then carries `no_anchor`).
    #[must_use]
    pub fn is_fork_quarantined(&self) -> bool {
        self.fork_quarantine.is_some()
    }

    /// ADR-0064: header-only view of this record's terminal commit for
    /// the forensic [`ForkSnapshot`] — the retained commit at the current
    /// revision when history holds it, else a header synthesized from the
    /// head fields (without signature material, which lives only in the
    /// retained log). Containment must not depend on log retention, so a
    /// truncated `commit_log` degrades the snapshot, never the marker.
    #[must_use]
    pub fn terminal_commit_header(&self) -> state_commit::GroupStateCommit {
        if let Some(retained) = self
            .commit_log
            .iter()
            .rev()
            .find(|rc| rc.commit.revision == self.state_revision)
        {
            return retained.commit.clone();
        }
        state_commit::GroupStateCommit {
            group_id: self.stable_group_id().to_string(),
            revision: self.state_revision,
            prev_state_hash: self.prev_state_hash.clone(),
            roster_root: state_commit::roster_root_of_projection(&state_commit::roster_projection(
                &self.members_v2,
            )),
            policy_hash: state_commit::compute_policy_hash(&self.policy),
            public_meta_hash: state_commit::compute_public_meta_hash(&self.public_meta()),
            security_binding: self.security_binding.clone(),
            state_hash: self.state_hash.clone(),
            withdrawn: self.withdrawn,
            committed_by: String::new(),
            committed_at: self.updated_at,
            signer_public_key: String::new(),
            signature: String::new(),
        }
    }

    /// Create a new `GroupInfo` with the given policy (defaults to `private_secure`).
    #[must_use]
    pub fn new(name: String, description: String, creator: AgentId, mls_group_id: String) -> Self {
        Self::with_policy(
            name,
            description,
            creator,
            mls_group_id,
            GroupPolicy::default(),
        )
    }

    /// Create a new `GroupInfo` with an explicit policy.
    #[must_use]
    pub fn with_policy(
        name: String,
        description: String,
        creator: AgentId,
        mls_group_id: String,
        policy: GroupPolicy,
    ) -> Self {
        let now = now_millis();
        let metadata_topic = format!(
            "x0x.group.{}.meta",
            &mls_group_id[..16.min(mls_group_id.len())]
        );
        let chat_topic_prefix = format!(
            "x0x.group.{}.chat",
            &mls_group_id[..16.min(mls_group_id.len())]
        );
        let discovery_card_topic = if policy.discoverability != GroupDiscoverability::Hidden {
            Some(format!(
                "x0x.group.{}.card",
                &mls_group_id[..16.min(mls_group_id.len())]
            ))
        } else {
            None
        };

        let creator_hex = hex::encode(creator.as_bytes());
        let mut members_v2 = BTreeMap::new();
        members_v2.insert(
            creator_hex.clone(),
            GroupMember::new_admin(creator_hex.clone(), None, now),
        );

        let shared_secret = if policy.confidentiality == GroupConfidentiality::MlsEncrypted {
            use rand::RngCore;
            let mut secret = vec![0u8; 32];
            rand::thread_rng().fill_bytes(&mut secret);
            Some(secret)
        } else {
            None
        };

        let genesis = state_commit::GroupGenesis::with_existing_id(
            mls_group_id.clone(),
            creator_hex.clone(),
            now,
            String::new(),
        );

        let confidentiality = policy.confidentiality;
        let mut info = Self {
            members: BTreeSet::new(),
            display_names: HashMap::new(),
            membership_revision: 0,

            name,
            description,
            creator,
            created_at: now,
            updated_at: now,
            mls_group_id,
            metadata_topic,
            chat_topic_prefix,
            policy,
            policy_revision: 0,
            roster_revision: 0,
            members_v2,
            join_requests: BTreeMap::new(),
            discovery_card_topic,
            displaced_certificates: BTreeMap::new(),
            commit_log: Vec::new(),
            shared_secret,
            secret_epoch: 0,
            // The generic constructor stays on the GSS plane. The daemon create
            // path picks TreeKEM, so card-import stubs are not relabelled.
            secure_plane: SecureGroupPlane::Gss,

            genesis: Some(genesis),
            state_revision: 0,
            state_hash: String::new(),
            prev_state_hash: None,
            security_binding: match confidentiality {
                GroupConfidentiality::MlsEncrypted | GroupConfidentiality::Unknown => {
                    Some("gss:epoch=0".into())
                }
                GroupConfidentiality::SignedPublic => None,
            },
            tags: Vec::new(),
            avatar_url: None,
            banner_url: None,
            withdrawn: false,
            owner_cert_reverify_required: false,
            home: None,
            invite_lineage: None,
            fork_quarantine: None,
            mandate_capability: BTreeMap::new(),
            issued_invite_secrets: HashSet::new(),
            issued_invites: HashMap::new(),
            card_delegation: None,
            delegation_floor: None,
            delegation_floor_until: None,
            max_minted_delegation_expires_at: None,
            minted_delegations: BTreeMap::new(),
            stub_delegated_authority: None,
        };
        info.recompute_state_hash();
        info
    }

    /// Rotate the group's shared secret (called on ban/remove in MlsEncrypted
    /// groups). Returns the new secret and new epoch. Previous-epoch content
    /// encrypted by members still in the group is NOT decryptable at the new
    /// epoch — that's forward secrecy across epochs.
    ///
    /// Callers must arrange to distribute the new secret to remaining members
    /// (never to the departed/banned peer).
    ///
    /// Phase D.3: also refreshes `security_binding` so the next state commit
    /// incorporates the new epoch into `state_hash`.
    #[must_use]
    pub fn rotate_shared_secret(&mut self) -> (Vec<u8>, u64) {
        use rand::RngCore;
        let mut new_secret = vec![0u8; 32];
        rand::thread_rng().fill_bytes(&mut new_secret);
        self.secret_epoch = self.secret_epoch.saturating_add(1);
        self.shared_secret = Some(new_secret.clone());
        self.security_binding = Some(format!("gss:epoch={}", self.secret_epoch));
        (new_secret, self.secret_epoch)
    }

    /// The stable `group_id` (Phase D.3). Falls back to `mls_group_id` for
    /// pre-D.3 groups where genesis has not yet been reconstructed.
    #[must_use]
    pub fn stable_group_id(&self) -> &str {
        self.genesis
            .as_ref()
            .map(|g| g.group_id.as_str())
            .unwrap_or(self.mls_group_id.as_str())
    }

    /// Snapshot of the public metadata that contributes to the state hash.
    #[must_use]
    pub fn public_meta(&self) -> state_commit::GroupPublicMeta {
        state_commit::GroupPublicMeta {
            name: self.name.clone(),
            description: self.description.clone(),
            tags: self.tags.clone(),
            avatar_url: self.avatar_url.clone(),
            banner_url: self.banner_url.clone(),
            home_digest: self.home.as_ref().map(state_commit::compute_home_digest),
        }
    }

    /// Recompute and store `state_hash` from the current fields. Called
    /// after every mutation; also called by constructors and the v1
    /// migration path so new and migrated groups have a valid hash.
    pub fn recompute_state_hash(&mut self) {
        let roster_root = state_commit::compute_roster_root(&self.members_v2);
        let policy_hash = state_commit::compute_policy_hash(&self.policy);
        let meta_hash = state_commit::compute_public_meta_hash(&self.public_meta());
        self.state_hash = state_commit::compute_state_hash(
            self.stable_group_id(),
            self.state_revision,
            self.prev_state_hash.as_deref(),
            &roster_root,
            &policy_hash,
            &meta_hash,
            self.security_binding.as_deref(),
            self.withdrawn,
        );
    }

    /// Whether the stored `state_hash` matches the state as currently
    /// populated — i.e. nothing (including ADR-0038 `home` metadata, whose
    /// digest rides the meta hash) changed since the last seal. Restore
    /// paths use this to detect legacy-unsigned or tampered Home metadata
    /// (round-2 fix 1): a `9c86f2d`-era Home (sealed before `home_digest`
    /// existed) decodes with a state hash that does NOT commit to its
    /// metadata.
    #[must_use]
    pub fn state_hash_is_current(&self) -> bool {
        let roster_root = state_commit::compute_roster_root(&self.members_v2);
        let policy_hash = state_commit::compute_policy_hash(&self.policy);
        let meta_hash = state_commit::compute_public_meta_hash(&self.public_meta());
        let recomputed = state_commit::compute_state_hash(
            self.stable_group_id(),
            self.state_revision,
            self.prev_state_hash.as_deref(),
            &roster_root,
            &policy_hash,
            &meta_hash,
            self.security_binding.as_deref(),
            self.withdrawn,
        );
        recomputed == self.state_hash
    }

    /// ADR 0108 §1: whether this group is a committed Home scope, the
    /// per-group predicate that selects the Home verdict rule (§4).
    ///
    /// True when all of these hold:
    /// - the group carries Home metadata (`home`);
    /// - its policy is EXACTLY the Home policy for its owner, on all five
    ///   axes ([`GroupPolicy::home`], the check `routes/home.rs` makes);
    /// - it is not withdrawn;
    /// - that metadata is committed: the newest retained commit in
    ///   `commit_log` signed this record's public-metadata hash, which
    ///   covers the Home digest. A commit enters the log only after it
    ///   validated or was sealed here (`retain_commit`).
    ///
    /// Deliberately NOT [`Self::state_hash_is_current`]: a seal evaluates
    /// its working copy, which already holds the seat write, and the
    /// ADR 0107 serving guard evaluates a clone trimmed to one seat. Both
    /// change the roster root; neither changes the public metadata. An
    /// empty `commit_log` (nothing verified yet) is not Home scope, so it
    /// keeps today's rule. Uncommitted metadata, such as a seal that
    /// renames the Home, also keeps today's rule.
    #[must_use]
    pub fn is_home_scope(&self) -> bool {
        let Some(owner) = self.policy.admission.owner_certified_user_id() else {
            return false;
        };
        if self.home.is_none() || self.withdrawn || self.policy != GroupPolicy::home(owner) {
            return false;
        }
        self.commit_log.last().is_some_and(|newest| {
            newest.commit.public_meta_hash
                == state_commit::compute_public_meta_hash(&self.public_meta())
        })
    }

    /// Seal the current (already-mutated) state into a signed commit.
    ///
    /// - bumps `state_revision` by 1,
    /// - records `prev_state_hash = self.state_hash` (pre-bump hash),
    /// - recomputes the new `state_hash`,
    /// - returns a signed [`state_commit::GroupStateCommit`].
    ///
    /// Callers must mutate the group first (e.g. `add_member`, `ban_member`,
    /// policy update) **and then** call `seal_commit` to produce the
    /// authority-signed commit that can be published and verified by peers.
    ///
    /// ADR-0038: for [`policy::GroupAdmission::OwnerCertified`] groups this
    /// method REFUSES to seal — an OwnerCertified roster must never be
    /// committed without certificate evidence, because the seal is the
    /// re-verification point that evicts revoked/expired/uncertified
    /// members. Use [`Self::seal_commit_with_owner_certs`], which takes the
    /// evidence snapshot and enforces the rule. Refusing (rather than
    /// sealing blind) makes a forgotten enforcement point fail loudly at the
    /// seal instead of silently certifying an unverified roster.
    pub fn seal_commit(
        &mut self,
        keypair: &AgentKeypair,
        now_ms: u64,
    ) -> Result<state_commit::GroupStateCommit, state_commit::ApplyError> {
        if self.policy.admission.owner_certified_user_id().is_some() {
            return Err(state_commit::ApplyError::OwnerCertifiedEvidenceRequired {
                group_id: self.stable_group_id().to_string(),
            });
        }
        self.seal_commit_inner(keypair, now_ms)
    }

    /// ADR-0038 seal path for OwnerCertified groups (and a valid choice for
    /// any group): re-verify every active member's `AgentCertificate`
    /// against the admission owner BEFORE the commit is signed, roster-remove
    /// (evict) the failures, then seal. Returns the commit plus the evicted
    /// `(agent_hex, failure)` pairs so the caller can publish `MemberRemoved`
    /// events and re-seal the group secret to the survivors — the roster
    /// prune alone must never be the end of an eviction that also needs a
    /// rekey.
    ///
    /// Eviction removals may trip [`state_commit::enforce_last_admin_invariant`]
    /// (e.g. the sole admin's own certificate expired): the seal fails and
    /// the local state is left unmutated-by-the-commit — fail-closed per the
    /// ADR's "Home locks itself out" consequence; recovery is owner-key
    /// re-certification, not a weaker seal.
    pub fn seal_commit_with_owner_certs(
        &mut self,
        keypair: &AgentKeypair,
        now_ms: u64,
        verdict: &owner_cert::OwnerCertVerdict,
    ) -> Result<
        (
            state_commit::GroupStateCommit,
            Vec<(String, owner_cert::OwnerCertFailure)>,
        ),
        state_commit::ApplyError,
    > {
        let original = self.clone();
        let signer_hex = hex::encode(keypair.agent_id().as_bytes());
        let evicted = self.enforce_owner_certified_admission(&signer_hex, verdict);
        match self.seal_commit_inner(keypair, now_ms) {
            Ok(commit) => {
                // Only an all-clean verdict lifts the restore quarantine. Routine
                // mutations seal through here, so the fork-quarantine marker stays.
                if verdict.is_all_clean() {
                    self.owner_cert_reverify_required = false;
                }
                Ok((commit, evicted))
            }
            Err(err) => {
                *self = original;
                Err(err)
            }
        }
    }

    /// ADR-0064 r2 (maintainer decision on the clear rule): the ONLY
    /// local owner anchor that may clear the fork-quarantine marker.
    /// Called exclusively from the EXPLICIT evidence-bearing seal route
    /// (`POST /groups/:id/state/seal` → `owner_certified_seal_with_eviction`)
    /// after its seal succeeded — never from the shared
    /// [`Self::seal_commit_with_owner_certs`] wrapper that ~22 routine
    /// mutation sites (rename, policy, add/ban/promote, …) seal through.
    /// All three conditions must hold:
    /// - the group has an owner axis, AND the marker itself does not claim
    ///   `no_anchor` (ADR-0066 §2: the policy test and the marker's own
    ///   claim are separate facts, and the marker's claim is
    ///   authoritative — see
    ///   [`ForkQuarantine::owner_anchored_clear_permitted`]);
    /// - the local install holds the OWNER USER KEY, fenced exactly like
    ///   the #469 A1b invite fence (`owner_key_unavailable`): the key is
    ///   loaded AND its derived user id EQUALS the policy owner — an
    ///   agent-key seal with only an ADR-0038 certificate verdict is not
    ///   an owner anchor;
    /// - the sealed revision (`self.state_revision`, already bumped by
    ///   the seal that accompanies this call) is STRICTLY greater than
    ///   the evidenced revision — a same-revision sibling never clears.
    pub fn clear_fork_quarantine_on_explicit_owner_seal(
        &mut self,
        owner_user_key: Option<&crate::identity::UserKeypair>,
    ) {
        let Some(marker) = self.fork_quarantine.as_ref() else {
            return;
        };
        let Some(owner_id) = self.policy.admission.owner_certified_user_id() else {
            return;
        };
        let owner_key_held = owner_user_key.is_some_and(|kp| {
            crate::identity::UserId::from_public_key(kp.public_key()) == *owner_id
        });
        if !owner_key_held || !marker.owner_anchored_clear_permitted(self.state_revision) {
            return;
        }
        self.fork_quarantine = None;
        self.reset_fork_evidence_after_quarantine_clear();
    }

    /// ADR-0064 slice 4 (Decision §3, slice-1 residual): EVERY marker
    /// clear re-arms the stored fork-evidence silence gate
    /// (`invite_lineage.fork_evidence`). Before slice 4 a clear left the
    /// stored evidence in place, so `evaluate_fork_evidence_candidate`
    /// silenced every later conflict — containment was one-shot per
    /// group per node. Resetting the gate makes the next authenticated
    /// conflict re-evaluate, re-install evidence, and re-quarantine.
    /// The in-process diagnostics once-set is identity-keyed, so a
    /// genuinely NEW fork identity still fires its once-only warn.
    pub fn reset_fork_evidence_after_quarantine_clear(&mut self) {
        if let Some(lineage) = self.invite_lineage.as_mut() {
            lineage.fork_evidence = None;
        }
    }

    /// ADR-0038 (review B3): seal WITHOUT auto-pruning — for the sequential
    /// eviction engine, which has ALREADY applied its own single-member
    /// roster removal for this transition and must not let the seal
    /// silently prune the remaining failing members into the same
    /// unrepresentable commit (they get their own transitions on the next
    /// loop iteration). Contract: the caller has run
    /// [`Self::owner_cert_verdict`] and is mid-eviction; this method only
    /// advances the chain. Round-4: it deliberately does NOT lift the
    /// restore quarantine — that happens only when the engine's final
    /// verdict is all-clean (via `seal_commit_with_owner_certs`).
    pub fn seal_commit_evicting(
        &mut self,
        keypair: &AgentKeypair,
        now_ms: u64,
    ) -> Result<state_commit::GroupStateCommit, state_commit::ApplyError> {
        self.seal_commit_inner(keypair, now_ms)
    }
    fn seal_commit_inner(
        &mut self,
        keypair: &AgentKeypair,
        now_ms: u64,
    ) -> Result<state_commit::GroupStateCommit, state_commit::ApplyError> {
        self.refuse_unknown_variants()?;
        state_commit::enforce_last_admin_invariant(&self.members_v2, self.withdrawn)?;
        if self.withdrawn {
            let signer_hex = hex::encode(keypair.agent_id().as_bytes());
            let authorized =
                state_commit::active_signer_is_admin_or_higher(&self.members_v2, &signer_hex)
                    || self.sole_member_in_being_excluding_join_markers(&signer_hex);
            if !authorized {
                return Err(state_commit::ApplyError::Unauthorized {
                    signer: signer_hex,
                    action: state_commit::ActionKind::AdminOrHigher.name(),
                });
            }
        }
        if self.genesis.is_none() {
            let creator_hex = hex::encode(self.creator.as_bytes());
            self.genesis = Some(state_commit::GroupGenesis::with_existing_id(
                self.mls_group_id.clone(),
                creator_hex,
                self.created_at,
                // Derived from `mls_group_id`: the migration is idempotent across restarts.
                hex::encode(blake3::hash(self.mls_group_id.as_bytes()).as_bytes()),
            ));
        }
        // `state_hash` is still the last committed state here; the new
        // commit's `prev_state_hash` must link to it.
        let prev = self.state_hash.clone();
        self.state_revision = self.state_revision.saturating_add(1);
        self.prev_state_hash = Some(prev.clone());
        self.updated_at = now_ms;
        self.recompute_state_hash();

        let roster_root = state_commit::compute_roster_root(&self.members_v2);
        let policy_hash = state_commit::compute_policy_hash(&self.policy);
        let meta_hash = state_commit::compute_public_meta_hash(&self.public_meta());

        let commit = state_commit::GroupStateCommit::sign(
            self.stable_group_id().to_string(),
            self.state_revision,
            Some(prev),
            roster_root,
            policy_hash,
            meta_hash,
            self.security_binding.clone(),
            self.withdrawn,
            now_ms,
            keypair,
        )?;
        self.retain_commit(&commit);
        Ok(commit)
    }

    /// ADR-0038: which ACTIVE members of an OwnerCertified group currently
    /// FAIL re-verification — the pure PEEK used by ordinary seals to fail
    /// closed (typed error) instead of silently pruning (review B3).
    /// Seating ladder per member: revoked → fail; an announce-resolved
    /// certificate that verifies → seated; otherwise the ROSTER-EMBEDDED
    /// certificate (the committed evidence the signed chain covers) →
    /// seated; neither → fail.
    ///
    /// v1 policy (documented): re-certification rebinding happens at the
    /// admission paths (invite-accept / admin add bind the fresh cert into
    /// the roster and carry it in the MemberAdded event). Seal-time
    /// verification never mutates a surviving member's roster entry, so
    /// every seal's roster is either unchanged or evicting — always
    /// representable to receivers.
    ///
    /// ADR 0108 §4: in a Home scope ([`Self::is_home_scope`]) an anonymous
    /// announced digest from the agent's bound machine is no disclosure,
    /// exactly as in [`Self::owner_cert_verdict`], so the two stay
    /// consistent.
    #[must_use]
    pub fn owner_cert_admission_failures(
        &self,
        evidence: &owner_cert::OwnerCertEvidence,
    ) -> Vec<(String, owner_cert::OwnerCertFailure)> {
        let Some(owner) = self.policy.admission.owner_certified_user_id().copied() else {
            return Vec::new();
        };
        let home_scope = self.is_home_scope();
        let now = evidence.now_unix();
        self.members_v2
            .iter()
            .filter(|(_, m)| m.is_active())
            .filter_map(|(agent_hex, m)| {
                if evidence.is_revoked(agent_hex) {
                    return Some((agent_hex.clone(), owner_cert::OwnerCertFailure::Revoked));
                }
                let check = |cert: &crate::identity::AgentCertificate| {
                    owner_cert::verify_cert_against_owner(&owner, agent_hex, cert, false, now)
                };
                if evidence
                    .cert_for(agent_hex)
                    .is_some_and(|cert| check(cert).is_ok())
                {
                    return None;
                }
                let embedded_is_stale = m.certificate.as_ref().is_some_and(|cert| {
                    evidence
                        .disclosed_digest_for(agent_hex, home_scope)
                        .is_some_and(|announced| {
                            announced
                                != crate::announce_v3::cert_digest(
                                    &cert.user_id().ok(),
                                    &Some(cert.clone()),
                                )
                        })
                });
                if !embedded_is_stale
                    && m.certificate
                        .as_ref()
                        .is_some_and(|cert| check(cert).is_ok())
                {
                    return None;
                }

                let failure = evidence
                    .cert_for(agent_hex)
                    .map(check)
                    .unwrap_or_else(|| Err(owner_cert::OwnerCertFailure::NoCertificate))
                    .err()
                    .unwrap_or(owner_cert::OwnerCertFailure::NoCertificate);
                Some((agent_hex.clone(), failure))
            })
            .collect()
    }

    /// #1023 (Engineer ruling 1 Nov 2026 02:36 GMT): whether `agent_hex`
    /// is this group's CREATOR whose own EMBEDDED certificate is expired —
    /// the seat every eviction path must spare. The hold keys on the
    /// COMMITTED (embedded) certificate's failure, never an announced
    /// one, so a creator whose committed certificate fails for any other
    /// reason (wrong owner, wrong agent, a bad signature) is NOT held,
    /// and a creator without bytes is not "its own expired certificate".
    /// `owner_cert_verdict` holds such a seat at `DigestPending`; the S4
    /// eviction paths use this same predicate to treat the held creator
    /// as non-blocking, so revocation evictions of other members still
    /// seal.
    #[must_use]
    pub fn creator_expired_certificate_hold(&self, agent_hex: &str, now_unix: u64) -> bool {
        if agent_hex != hex::encode(self.creator.as_bytes()) {
            return false;
        }
        let Some(cert) = self
            .members_v2
            .get(agent_hex)
            .and_then(|member| member.certificate.as_ref())
        else {
            return false;
        };
        let Some(owner) = self.policy.admission.owner_certified_user_id() else {
            return false;
        };
        matches!(
            owner_cert::verify_cert_against_owner(owner, agent_hex, cert, false, now_unix),
            Err(owner_cert::OwnerCertFailure::Expired)
        )
    }

    /// Round-4 prescriptive: THE single grace-aware, digestpending-fetch
    /// aware evaluation of an OwnerCertified roster. Called ONCE per
    /// operation; every seal path consumes the returned
    /// [`owner_cert::OwnerCertVerdict`] instance — no seal re-derives a
    /// verdict or reads the wall clock again, so evaluation and commit
    /// cannot disagree (structural TOCTOU removal).
    ///
    /// Ladder per ACTIVE member: revoked → `Failed`; live digest-coupled
    /// cert verifies → `Clean`; otherwise the roster-embedded cert —
    /// unless the agent's latest announced digest differs from the
    /// embedded cert's digest (STALE — must not seat) — verifies →
    /// `Clean`; evidence in flight (warranted digest, cert unresolved,
    /// including an expired/stale embedded cert mid-rotation) or totally
    /// missing → `InGrace` (first observation stamps
    /// `certificate_missing_since_ms`); any other present-but-failing
    /// certificate → `Failed` (definitive, no grace) — EXCEPT the
    /// creator's own EXPIRED certificate, which holds at `DigestPending`
    /// ([`Self::creator_expired_certificate_hold`], Engineer ruling 1 Nov
    /// 2026 02:36 GMT: never eviction-eligible from that alone, never
    /// `Clean` until a renewal lands).
    ///
    /// ADR 0108 §4 (the Home verdict rule, #1143): in a committed Home
    /// scope ([`Self::is_home_scope`]) the canonical anonymous announced
    /// digest, announced by the agent's current authenticated bound machine,
    /// is absence of public disclosure, the same as no discovery entry
    /// ([`owner_cert::OwnerCertEvidence::disclosed_digest_for`]). That
    /// digest is never stale against the embedded certificate, never a
    /// warranted fetch and never starts grace, so a valid embedded
    /// certificate is `Clean` and its grace stamp is cleared. An anonymous
    /// digest from any other machine keeps the rule above (ADR 0108's
    /// premise: only the bound machine can send it). A certificate-bearing
    /// announced digest that differs keeps today's stale handling; invalid,
    /// wrong-owner, wrong-agent, expired or revoked evidence never becomes
    /// `Clean`; digest-only seats stay `DigestPending`. Ordinary groups
    /// keep the rule above unchanged. Every caller (the eviction path, the
    /// seal and the ADR 0107 serving guard) gets the rule here.
    pub fn owner_cert_verdict(
        &mut self,
        evidence: &owner_cert::OwnerCertEvidence,
    ) -> owner_cert::OwnerCertVerdict {
        let Some(owner) = self.policy.admission.owner_certified_user_id().copied() else {
            return owner_cert::OwnerCertVerdict {
                evaluated_at_ms: now_millis(),
                per_member: std::collections::HashMap::new(),
            };
        };
        let home_scope = self.is_home_scope();
        let now = evidence.now_unix();
        let now_ms = now_millis();
        let grace_ms = owner_cert::OWNER_CERT_MISSING_EVIDENCE_GRACE_SECS * 1_000;
        let mut per_member = std::collections::HashMap::new();
        let active_hexes: Vec<String> = self
            .members_v2
            .values()
            .filter(|m| m.is_active())
            .map(|m| m.agent_id.clone())
            .collect();
        for agent_hex in active_hexes {
            let check = |cert: &crate::identity::AgentCertificate| {
                owner_cert::verify_cert_against_owner(&owner, &agent_hex, cert, false, now)
            };
            let resolved = evidence.cert_for(&agent_hex);
            let embedded = self
                .members_v2
                .get(&agent_hex)
                .and_then(|m| m.certificate.clone());
            let clear_ts = |members: &mut BTreeMap<String, GroupMember>| {
                if let Some(m) = members.get_mut(&agent_hex) {
                    m.certificate_missing_since_ms = None;
                }
            };
            if evidence.is_revoked(&agent_hex) {
                clear_ts(&mut self.members_v2);
                per_member.insert(
                    agent_hex,
                    owner_cert::MemberCertStatus::Failed {
                        reason: owner_cert::OwnerCertFailure::Revoked,
                    },
                );
                continue;
            }
            let digest_only = embedded.is_none()
                && self
                    .members_v2
                    .get(&agent_hex)
                    .and_then(|m| m.certificate_digest.as_ref())
                    .is_some();
            if digest_only {
                clear_ts(&mut self.members_v2);
                per_member.insert(agent_hex, owner_cert::MemberCertStatus::DigestPending);
                continue;
            }
            let embedded_is_stale = embedded.as_ref().is_some_and(|cert| {
                evidence
                    .disclosed_digest_for(&agent_hex, home_scope)
                    .is_some_and(|announced| {
                        announced
                            != crate::announce_v3::cert_digest(
                                &cert.user_id().ok(),
                                &Some(cert.clone()),
                            )
                    })
            });
            if resolved.is_some_and(|cert| check(cert).is_ok())
                || (!embedded_is_stale && embedded.as_ref().is_some_and(|cert| check(cert).is_ok()))
            {
                clear_ts(&mut self.members_v2);
                per_member.insert(agent_hex, owner_cert::MemberCertStatus::Clean);
                continue;
            }
            if evidence.disclosed_fetch_in_flight(&agent_hex, home_scope) {
                match Self::apply_missing_evidence_grace(
                    &mut self.members_v2,
                    &agent_hex,
                    now_ms,
                    grace_ms,
                ) {
                    Some(since_ms) => {
                        per_member.insert(
                            agent_hex,
                            owner_cert::MemberCertStatus::InGrace { since_ms },
                        );
                    }
                    None => {
                        if self.creator_expired_certificate_hold(&agent_hex, now) {
                            per_member
                                .insert(agent_hex, owner_cert::MemberCertStatus::DigestPending);
                            continue;
                        }
                        per_member.insert(
                            agent_hex,
                            owner_cert::MemberCertStatus::Failed {
                                reason: owner_cert::OwnerCertFailure::NoCertificate,
                            },
                        );
                    }
                }
                continue;
            }
            if resolved.is_some() || embedded.is_some() {
                clear_ts(&mut self.members_v2);
                let reason = resolved
                    .and_then(|cert| check(cert).err())
                    .or_else(|| embedded.as_ref().and_then(|cert| check(cert).err()))
                    .unwrap_or(owner_cert::OwnerCertFailure::NoCertificate);
                if self.creator_expired_certificate_hold(&agent_hex, now) {
                    per_member.insert(agent_hex, owner_cert::MemberCertStatus::DigestPending);
                    continue;
                }
                per_member.insert(agent_hex, owner_cert::MemberCertStatus::Failed { reason });
                continue;
            }
            match Self::apply_missing_evidence_grace(
                &mut self.members_v2,
                &agent_hex,
                now_ms,
                grace_ms,
            ) {
                Some(since_ms) => {
                    per_member.insert(
                        agent_hex,
                        owner_cert::MemberCertStatus::InGrace { since_ms },
                    );
                }
                None => {
                    per_member.insert(
                        agent_hex,
                        owner_cert::MemberCertStatus::Failed {
                            reason: owner_cert::OwnerCertFailure::NoCertificate,
                        },
                    );
                }
            }
        }
        owner_cert::OwnerCertVerdict {
            evaluated_at_ms: now_ms,
            per_member,
        }
    }

    fn apply_missing_evidence_grace(
        members_v2: &mut BTreeMap<String, GroupMember>,
        agent_hex: &str,
        now_ms: u64,
        grace_ms: u64,
    ) -> Option<u64> {
        let since = members_v2
            .get(agent_hex)
            .and_then(|m| m.certificate_missing_since_ms);
        match since {
            Some(ts) if now_ms.saturating_sub(ts) < grace_ms => Some(ts),
            Some(_) => None,
            None => {
                if let Some(m) = members_v2.get_mut(agent_hex) {
                    m.certificate_missing_since_ms = Some(now_ms);
                }
                Some(now_ms)
            }
        }
    }

    /// ADR-0038: roster-remove (evict) exactly the members returned by
    /// [`Self::owner_cert_admission_failures`]. Mutation ONLY — callers are
    /// the explicit eviction+rekey paths that seal the pruned roster in the
    /// same transition and emit a receiver-representable `MemberRemoved`.
    /// Ordinary seals call the peek and refuse instead.
    pub fn enforce_owner_certified_admission(
        &mut self,
        authority_hex: &str,
        verdict: &owner_cert::OwnerCertVerdict,
    ) -> Vec<(String, owner_cert::OwnerCertFailure)> {
        let failures = verdict.failed();
        for (agent_hex, failure) in &failures {
            tracing::warn!(
                group_id = %self.stable_group_id(),
                member = %agent_hex,
                reason = %failure,
                "ADR-0038: evicting member failing OwnerCertified re-verification"
            );
            self.remove_member(agent_hex, Some(authority_hex.to_string()));
        }
        failures
    }

    /// ADR-0038: bind the verified `AgentCertificate` into a member's roster
    /// entry so the signed state-commit's roster root covers it.
    ///
    /// Invite-auth #468/#469 (design v5 D2): a member whose entry already
    /// carries a committed `certificate_digest` (e.g. re-admitted from a
    /// key-stripped roster or a projection) may ONLY receive bytes hashing
    /// to that digest — the digest is part of the signed roster root, so
    /// silently installing different bytes would rewrite committed state
    /// under the chain. On success BOTH the bytes and their digest are
    /// stored, so a later strip can drop the bytes without losing the
    /// commitment. A missing member entry remains a no-op success (callers
    /// seed the roster entry first).
    pub fn set_member_certificate(
        &mut self,
        agent_id_hex: &str,
        certificate: crate::identity::AgentCertificate,
    ) -> Result<(), SetMemberCertificateError> {
        let digest = owner_cert::certificate_digest_hex(&certificate);
        let Some(m) = self.members_v2.get_mut(agent_id_hex) else {
            return Ok(());
        };
        if m.certificate_digest
            .as_deref()
            .is_some_and(|committed| committed != digest)
        {
            return Err(SetMemberCertificateError::CertificateDigestMismatch);
        }
        m.certificate = Some(certificate);
        m.certificate_digest = Some(digest);
        m.updated_at = now_millis();
        Ok(())
    }

    /// Invite-auth #468/#469 (design v5 D2 / v6 E2): hydrate DIGEST-ONLY
    /// seats with certificate bytes. For every member with
    /// `certificate == None` and a committed `certificate_digest` whose
    /// digest equals a provided certificate's digest, the bytes are
    /// installed via [`Self::set_member_certificate`] (which re-checks the
    /// digest and stamps both fields). A provided certificate that matches
    /// no committed digest (or belongs to a byte-bearing member) is ignored
    /// and logged — hydration never rewrites committed state. #1023: seats
    /// no provided certificate covers fall back to the group's OWN
    /// retained-commit snapshots (`commit_log`), newest first, under the
    /// same digest-anchored rule — the retained chain is a certificate
    /// carrier, so a node holding it can hydrate with every other holder
    /// offline. Returns the number of members hydrated; the server
    /// broadcast bridge is the intended caller.
    pub fn hydrate_member_certificates(
        &mut self,
        certificates: &[(String, crate::identity::AgentCertificate)],
    ) -> usize {
        let mut from_commit_log: Vec<(String, crate::identity::AgentCertificate)> = Vec::new();
        for (agent_hex, member) in &self.members_v2 {
            if member.certificate.is_some() {
                continue;
            }
            let Some(committed) = member.certificate_digest.as_deref() else {
                continue;
            };
            for retained in self.commit_log.iter().rev() {
                let Some(snapshot) = retained.roster.get(agent_hex) else {
                    continue;
                };
                let Some(cert) = snapshot.certificate.as_ref() else {
                    continue;
                };
                if owner_cert::certificate_digest_hex(cert) == committed {
                    from_commit_log.push((agent_hex.clone(), cert.clone()));
                    break;
                }
            }
        }
        let mut hydrated = 0usize;
        for (agent_hex, cert) in certificates.iter().chain(from_commit_log.iter()) {
            let Some(member) = self.members_v2.get(agent_hex) else {
                continue;
            };
            if member.certificate.is_some() {
                continue;
            }
            let Some(committed) = member.certificate_digest.clone() else {
                tracing::debug!(
                    group_id = %self.stable_group_id(),
                    member = %agent_hex,
                    "hydrate_member_certificates: member has no committed digest; skipping"
                );
                continue;
            };
            let digest = owner_cert::certificate_digest_hex(cert);
            if digest != committed {
                tracing::debug!(
                    group_id = %self.stable_group_id(),
                    member = %agent_hex,
                    "hydrate_member_certificates: certificate digest does not match the committed digest; ignoring"
                );
                continue;
            }
            if self.set_member_certificate(agent_hex, cert.clone()).is_ok() {
                hydrated += 1;
            }
        }
        hydrated
    }

    /// Invite-auth #468/#469 (design v5 D2): load-time repair for persisted
    /// records. An entry carrying BOTH certificate bytes and a stored
    /// `certificate_digest` that does not match those bytes is repaired to
    /// the bytes' digest — the BYTES are the authority when present (they
    /// are what verification and the roster root actually consumed at seal
    /// time; a mismatching stored digest is write-path corruption, e.g. a
    /// torn update across versions, and would go live the moment the bytes
    /// are stripped). Returns the number of entries repaired; the
    /// persisted-store load path calls this once per deserialized record.
    pub fn repair_member_certificate_digests(&mut self) -> usize {
        let group_id = self.stable_group_id().to_string();
        let mut repaired = 0usize;
        for (agent_hex, member) in &mut self.members_v2 {
            let Some(cert) = member.certificate.as_ref() else {
                continue;
            };
            let actual = owner_cert::certificate_digest_hex(cert);
            if member
                .certificate_digest
                .as_deref()
                .is_some_and(|stored| stored != actual)
            {
                tracing::warn!(
                    group_id = %group_id,
                    member = %agent_hex,
                    stored = ?member.certificate_digest,
                    actual = %actual,
                    "repairing mismatched member certificate digest to the certificate bytes' digest at load"
                );
                member.certificate_digest = Some(actual);
                repaired += 1;
            }
        }
        self.age_certificate_carry();
        repaired
    }

    /// ADR-0038: the roster-embedded certificate for `agent_id_hex` — the
    /// committed admission evidence — if any.
    #[must_use]
    pub fn committed_certificate(
        &self,
        agent_id_hex: &str,
    ) -> Option<&crate::identity::AgentCertificate> {
        self.members_v2
            .get(agent_id_hex)
            .and_then(|m| m.certificate.as_ref())
    }

    fn retain_commit(&mut self, commit: &state_commit::GroupStateCommit) {
        self.commit_log.push(state_commit::RetainedCommit::capture(
            commit.clone(),
            &self.members_v2,
            self.public_meta(),
        ));
        if self.commit_log.len() > COMMIT_LOG_CAP {
            let overflow = self.commit_log.len() - COMMIT_LOG_CAP;
            self.commit_log.drain(0..overflow);
            tracing::warn!(
                group_id = %self.stable_group_id(),
                dropped = overflow,
                cap = COMMIT_LOG_CAP,
                "commit_log exceeded cap; dropped oldest retained commits",
            );
        }
        self.age_certificate_carry();
    }

    /// #1023: strip snapshot certificate bytes from every retained link
    /// older than [`state_commit::RETAINED_CERT_CARRY_LINKS`] (Engineer
    /// rulings 31 Oct 2026 20:40 + 2 Nov 14:27 GMT: certificate bytes ride
    /// the TERMINAL LINK PLUS ONE, so the chain a JoinResult serves still
    /// holds bytes on its newest link while persisted growth stays small
    /// and fixed). A node that adopted or hydrated while a link carried
    /// bytes keeps what it seated. Every commit-log append site calls
    /// this.
    pub fn age_certificate_carry(&mut self) {
        let carry_from = self
            .commit_log
            .len()
            .saturating_sub(state_commit::RETAINED_CERT_CARRY_LINKS);
        for retained in &mut self.commit_log[..carry_from] {
            for snapshot in retained.roster.values_mut() {
                snapshot.certificate = None;
            }
        }
    }

    /// Mark the group as withdrawn and seal the terminal higher-revision
    /// commit. A withdrawn group is superseded immediately for public
    /// discovery purposes — peers holding stale public cards must drop them
    /// on receipt of this commit regardless of TTL. Successful withdrawal also
    /// clears local GSS key material; `GroupDeleted` carries the signed commit,
    /// not encrypted group content.
    ///
    /// Withdrawal is admin-authored; the sole member-in-being may also
    /// withdraw — they are the entire group, so their terminal exit IS the
    /// group's unanimous decision (#369 / PR #370 review item 3; a live
    /// group's sole ACTIVE member is normally admin-or-higher by the
    /// last-admin invariant, this covers legacy/invariant-violating rosters
    /// whose only member is a plain Member). Authorization is checked before
    /// the local state is marked withdrawn so rejected calls leave the group
    /// untouched.
    pub fn seal_withdrawal(
        &mut self,
        keypair: &AgentKeypair,
        now_ms: u64,
    ) -> Result<state_commit::GroupStateCommit, state_commit::ApplyError> {
        let signer_hex = hex::encode(keypair.agent_id().as_bytes());
        let authorized =
            state_commit::active_signer_is_admin_or_higher(&self.members_v2, &signer_hex)
                || self.sole_member_in_being_excluding_join_markers(&signer_hex);
        if !authorized {
            return Err(state_commit::ApplyError::Unauthorized {
                signer: signer_hex,
                action: state_commit::ActionKind::AdminOrHigher.name(),
            });
        }

        let original = self.clone();
        self.withdrawn = true;
        // A withdrawal seals through the inner path: owner-certificate
        // re-verification must not block the teardown of a group.
        match self.seal_commit_inner(keypair, now_ms) {
            Ok(commit) => {
                self.shared_secret = None;
                Ok(commit)
            }
            Err(err) => {
                *self = original;
                Err(err)
            }
        }
    }

    /// Accept a peer-authored signed non-terminal commit on the apply-side.
    ///
    /// Performs [`state_commit::validate_apply`] with the given action kind
    /// and, on success, updates the local chain fields (`state_revision`,
    /// `state_hash`, `prev_state_hash`) to mirror the commit. Domain-specific
    /// mutations (roster/policy/meta) are the caller's responsibility and must
    /// be performed **before** calling this method, so the post-mutation
    /// recomputed hash matches `commit.state_hash`.
    ///
    /// A live -> withdrawn transition is intentionally rejected here: terminal
    /// withdrawal must arrive through explicit terminal event handling so the
    /// withdrawn marker and key wipe stay one atomic act.
    pub fn apply_commit(
        &mut self,
        commit: &state_commit::GroupStateCommit,
        action_kind: state_commit::ActionKind,
    ) -> Result<(), state_commit::ApplyError> {
        let ctx = state_commit::ApplyContext {
            current_state_hash: &self.state_hash,
            current_revision: self.state_revision,
            current_withdrawn: self.withdrawn,
            members_v2: &self.members_v2,
            join_seat_marker_agents: self.join_seat_key_marker_agents(),
            group_id: self.stable_group_id(),
        };
        state_commit::validate_apply(&ctx, commit, action_kind)?;
        self.finalize_applied_commit(commit)
    }

    fn finalize_applied_commit_with_terminal_mode(
        &mut self,
        commit: &state_commit::GroupStateCommit,
        allow_live_withdrawal: bool,
    ) -> Result<(), state_commit::ApplyError> {
        self.refuse_unknown_variants()?;
        if self.withdrawn && !commit.withdrawn {
            return Err(state_commit::ApplyError::Withdrawn);
        }

        let live_to_withdrawn = !self.withdrawn && commit.withdrawn;
        if live_to_withdrawn && !allow_live_withdrawal {
            return Err(state_commit::ApplyError::Invariant(
                "live withdrawal commit requires terminal finalization".to_string(),
            ));
        }

        self.state_revision = commit.revision;
        self.prev_state_hash = commit.prev_state_hash.clone();
        self.withdrawn = commit.withdrawn;
        self.recompute_state_hash();
        if self.state_hash != commit.state_hash {
            return Err(state_commit::ApplyError::StateHashMismatch {
                expected: commit.state_hash.clone(),
                got: self.state_hash.clone(),
            });
        }
        // After the hash check: the roster checked here is the roster the
        // signed `roster_root` commits to.
        state_commit::enforce_last_admin_invariant(&self.members_v2, self.withdrawn)?;
        if live_to_withdrawn {
            self.shared_secret = None;
        }
        self.retain_commit(commit);
        Ok(())
    }

    fn refuse_unknown_variants(&self) -> Result<(), state_commit::ApplyError> {
        crate::wire_compat::reject_unknown("GroupInfo", self)
            .map(|_| ())
            .map_err(|e| state_commit::ApplyError::Invariant(e.to_string()))
    }

    /// Finalize a non-terminal commit **after** the caller has already performed
    /// any action-specific pre-validation and mirrored the payload
    /// mutation into `self`.
    ///
    /// This is the second half of D.4 apply-side handling: callers may
    /// need the pre-mutation roster view to validate signer authority
    /// (e.g. self-leave), then mutate local state, then verify the
    /// recomputed post-mutation hash matches the signed commit. This default
    /// finalizer deliberately rejects live -> withdrawn commits; use
    /// [`GroupInfo::finalize_applied_terminal_commit`] only from explicit
    /// terminal event handling.
    pub fn finalize_applied_commit(
        &mut self,
        commit: &state_commit::GroupStateCommit,
    ) -> Result<(), state_commit::ApplyError> {
        self.finalize_applied_commit_with_terminal_mode(commit, false)
    }

    /// #458 r4: fold a VERIFIED roster projection (its root already
    /// re-derived the signed `roster_root`) into the live roster: entries
    /// adopt the projection's role/state, members absent from the
    /// projection are removed (the projection is authoritative), and
    /// projection-only members are added minimally. Certificates already
    /// embedded in the local roster are preserved when their digest still
    /// matches the projection's. Invite-auth #468/#469 (design v5 D2):
    /// every materialized/updated entry also adopts the projection's
    /// `certificate_digest` — a mismatching local cert drops its bytes but
    /// keeps the committed digest, so projection members without local
    /// bytes seat digest-only (`MemberCertStatus::DigestPending`) instead
    /// of losing their committed evidence. #1023: an entry whose snapshot
    /// carries certificate bytes that hash to its committed digest seats
    /// the BYTES at adoption, so a chain served while the certificate
    /// holders were online keeps the group sealable after they go offline.
    pub fn apply_reconstructed_roster(
        &mut self,
        projection: &BTreeMap<String, state_commit::RosterMemberSnapshot>,
    ) {
        let dropped: Vec<String> = self
            .members_v2
            .keys()
            .filter(|id| !projection.contains_key(*id))
            .cloned()
            .collect();
        for id in dropped {
            self.members_v2.remove(&id);
        }
        for (id, snap) in projection {
            let snapshot_certificate = snap
                .certificate
                .as_ref()
                .filter(|cert| {
                    snap.certificate_digest.as_deref().is_some_and(|committed| {
                        owner_cert::certificate_digest_hex(cert) == committed
                    })
                })
                .cloned();
            match self.members_v2.get_mut(id) {
                Some(member) => {
                    member.role = snap.role;
                    member.state = snap.state;
                    let local_digest = member
                        .certificate
                        .as_ref()
                        .map(owner_cert::certificate_digest_hex);
                    if local_digest.as_deref() != snap.certificate_digest.as_deref() {
                        member.certificate = None;
                    }
                    member.certificate_digest = snap.certificate_digest.clone();
                    if member.certificate.is_none() {
                        member.certificate = snapshot_certificate;
                    }
                }
                None => {
                    let mut member =
                        GroupMember::new_member(id.clone(), None, None, self.updated_at);
                    member.role = snap.role;
                    member.state = snap.state;
                    member.certificate_digest = snap.certificate_digest.clone();
                    member.certificate = snapshot_certificate;
                    self.members_v2.insert(id.clone(), member);
                }
            }
        }
    }

    /// #458 r4: finalize the RECONSTRUCTED adoption. Unlike the r3 fork
    /// variant, the reconstruction must re-derive the terminal commit's
    /// FULL state hash — hash == content by construction; a differing
    /// hash is a failure. The metadata fields fold from the verified
    /// reconstruction, the chain fields from the terminal commit, and the
    /// entire verified chain is retained for audit.
    pub fn finalize_adopted_commit_reconstructed(
        &mut self,
        commit: &state_commit::GroupStateCommit,
        meta: &state_commit::GroupPublicMeta,
        chain: &[state_commit::RetainedCommit],
    ) -> Result<(), state_commit::ApplyError> {
        if self.withdrawn && !commit.withdrawn {
            return Err(state_commit::ApplyError::Withdrawn);
        }
        self.name = meta.name.clone();
        self.description = meta.description.clone();
        self.tags = meta.tags.clone();
        self.avatar_url = meta.avatar_url.clone();
        self.banner_url = meta.banner_url.clone();
        let roster_root = state_commit::compute_roster_root(&self.members_v2);
        if roster_root != commit.roster_root {
            return Err(state_commit::ApplyError::RosterRootMismatch {
                expected: commit.roster_root.clone(),
                got: roster_root,
            });
        }
        state_commit::enforce_last_admin_invariant(&self.members_v2, self.withdrawn)?;
        let recomputed = state_commit::compute_state_hash(
            self.stable_group_id(),
            commit.revision,
            commit.prev_state_hash.as_deref(),
            &roster_root,
            &commit.policy_hash,
            &state_commit::compute_public_meta_hash(&self.public_meta()),
            commit.security_binding.as_deref(),
            commit.withdrawn,
        );
        if recomputed != commit.state_hash {
            return Err(state_commit::ApplyError::StateHashMismatch {
                expected: commit.state_hash.clone(),
                got: recomputed,
            });
        }
        // On a non-TreeKEM plane the adopted binding is hash-consistent only:
        // no key material lets a joiner verify it.
        self.security_binding = commit.security_binding.clone();
        self.state_revision = commit.revision;
        self.prev_state_hash = commit.prev_state_hash.clone();
        self.state_hash = commit.state_hash.clone();
        for link in chain {
            self.commit_log.push(link.clone());
        }
        if self.commit_log.len() > COMMIT_LOG_CAP {
            let overflow = self.commit_log.len() - COMMIT_LOG_CAP;
            self.commit_log.drain(0..overflow);
        }
        self.retain_commit(commit);
        Ok(())
    }

    /// #458 r3: the chain-verified variant — retains the ENTIRE verified
    /// intervening chain (each link already signature- and linkage-checked
    /// by the caller) ahead of the terminal commit, so the adopted view's
    /// audit history matches what was actually verified.
    pub fn finalize_adopted_commit_roster_checked_with_chain(
        &mut self,
        commit: &state_commit::GroupStateCommit,
        chain: &[state_commit::GroupStateCommit],
    ) -> Result<(), state_commit::ApplyError> {
        let result = self.finalize_adopted_commit_roster_checked(commit);
        if result.is_ok() {
            for link in chain {
                self.retain_commit(link);
            }
        }
        result
    }

    /// #458 (review r2): finalize a commit a joiner stub ADOPTED across a
    /// `prev_state_hash` gap, WITHOUT ever blind-copying the commit's
    /// chain fields onto content they do not cover.
    ///
    /// Verified before anything mutates:
    /// - the reconstructed roster's root equals the commit's SIGNED
    ///   `roster_root` — the joiner's seat, role, state and committed
    ///   certificate are exactly what the authority signed;
    /// - the last-admin invariant holds on that roster.
    ///
    /// Then the joiner FORKS its local chain at its own frontier, keeping
    /// internal consistency: `state_revision` advances to the commit's
    /// revision and `security_binding` follows the commit (an epoch
    /// input), but `prev_state_hash` chains from the LOCAL hash and
    /// `state_hash` is RECOMPUTED from local content — never copied.
    /// Copying the commit's hash would bind the joiner's stored hash to
    /// intermediate metadata (e.g. a rename) the stub never saw, leaving
    /// hash ≠ content; the next normal apply/seal would then recompute
    /// and reject, wedging the very joiner this path exists to free.
    /// A forked joiner converges on later authority commits through this
    /// same roster-root-verified path until a full resync (restart,
    /// catch-up) rebuilds the chain link.
    pub fn finalize_adopted_commit_roster_checked(
        &mut self,
        commit: &state_commit::GroupStateCommit,
    ) -> Result<(), state_commit::ApplyError> {
        if self.withdrawn && !commit.withdrawn {
            return Err(state_commit::ApplyError::Withdrawn);
        }
        let roster_root = state_commit::compute_roster_root(&self.members_v2);
        if roster_root != commit.roster_root {
            return Err(state_commit::ApplyError::RosterRootMismatch {
                expected: commit.roster_root.clone(),
                got: roster_root,
            });
        }
        state_commit::enforce_last_admin_invariant(&self.members_v2, self.withdrawn)?;
        let prev = self.state_hash.clone();
        self.security_binding = commit.security_binding.clone();
        self.state_revision = commit.revision;
        self.prev_state_hash = Some(prev);
        self.recompute_state_hash();
        self.retain_commit(commit);
        Ok(())
    }

    /// Finalize an explicitly terminal, already-authorized withdrawal commit.
    ///
    /// This is the terminal counterpart to [`GroupInfo::finalize_applied_commit`]:
    /// callers must first run [`state_commit::validate_apply_terminal`] from the
    /// appropriate terminal event context (currently server `GroupDeleted`) and
    /// mirror any terminal metadata fields into `self`. On a live -> withdrawn
    /// transition this method clears GSS key material before retaining the
    /// terminal commit; the daemon's `GroupDeleted` path additionally tombstones
    /// the record and wipes local MLS/TreeKEM material.
    pub fn finalize_applied_terminal_commit(
        &mut self,
        commit: &state_commit::GroupStateCommit,
    ) -> Result<(), state_commit::ApplyError> {
        if !commit.withdrawn {
            return Err(state_commit::ApplyError::Invariant(
                "terminal finalization requires withdrawn commit".to_string(),
            ));
        }
        self.finalize_applied_commit_with_terminal_mode(commit, true)
    }

    /// Derive the per-message AEAD key from the group's current shared secret.
    /// Returns None if the group has no shared secret (e.g., SignedPublic, or
    /// the caller hasn't received a welcome yet).
    #[must_use]
    pub fn secure_message_key(&self) -> Option<Vec<u8>> {
        let secret = self.shared_secret.as_ref()?;
        Some(Self::derive_message_key(
            secret,
            self.secret_epoch,
            self.stable_group_id(),
        ))
    }

    /// Pure helper so both encryptor and decryptor derive the same key from
    /// (secret, epoch, group_id).
    #[must_use]
    pub fn derive_message_key(secret: &[u8], epoch: u64, group_id: &str) -> Vec<u8> {
        let mut material = Vec::with_capacity(secret.len() + 48);
        material.extend_from_slice(b"x0x.group.secure\0");
        material.extend_from_slice(secret);
        material.extend_from_slice(&epoch.to_le_bytes());
        material.extend_from_slice(group_id.as_bytes());
        let hash = blake3::hash(&material);
        hash.as_bytes()[..32].to_vec()
    }

    /// Migrate v1 (BTreeSet + display_names) data into v2 structured members.
    /// Also backfills Phase D.3 stable-genesis + state-hash fields for
    /// blobs written before D.3 landed. Idempotent: may be called multiple
    /// times.
    pub fn migrate_from_v1(&mut self) {
        if self.members_v2.is_empty() {
            let now = now_millis();
            let creator_hex = hex::encode(self.creator.as_bytes());
            let mut all_ids: BTreeSet<String> = self.members.clone();
            all_ids.insert(creator_hex.clone());
            for id in self.display_names.keys() {
                all_ids.insert(id.clone());
            }
            for id in all_ids {
                let display_name = self.display_names.get(&id).cloned();
                let member = if id == creator_hex {
                    GroupMember::new_admin(id.clone(), display_name, now)
                } else {
                    GroupMember::new_member(
                        id.clone(),
                        display_name,
                        Some(creator_hex.clone()),
                        now,
                    )
                };
                self.members_v2.insert(id, member);
            }
            if self.roster_revision == 0 {
                self.roster_revision = self.membership_revision;
            }
            if self.updated_at == 0 {
                self.updated_at = self.created_at;
            }
        }
        if self.genesis.is_none() {
            let creator_hex = hex::encode(self.creator.as_bytes());
            let nonce = hex::encode(blake3::hash(self.mls_group_id.as_bytes()).as_bytes());
            self.genesis = Some(state_commit::GroupGenesis::with_existing_id(
                self.mls_group_id.clone(),
                creator_hex,
                self.created_at,
                nonce,
            ));
        }
        if self.security_binding.is_none()
            && self.policy.confidentiality == GroupConfidentiality::MlsEncrypted
        {
            self.security_binding = Some(format!("gss:epoch={}", self.secret_epoch));
        }
        if self.state_hash.is_empty() {
            self.recompute_state_hash();
        }
    }

    /// Record an invite minted by this local authority. Invite-join v1 is
    /// deliberately one-time and role-capped to prevent replay and privilege
    /// escalation from joiner-authored metadata events.
    pub fn record_issued_invite(
        &mut self,
        secret: String,
        created_at_secs: u64,
        expires_at_secs: u64,
        max_role: GroupRole,
    ) {
        self.record_issued_invite_v2(
            secret,
            created_at_secs,
            expires_at_secs,
            max_role,
            None,
            InviteOrigin::Explicit,
            None,
        );
    }

    /// #469 A4/E3: full-arity mint recorder — intended joiner, origin and
    /// (for Card origin) the exact signed link to reuse.
    #[allow(clippy::too_many_arguments)]
    pub fn record_issued_invite_v2(
        &mut self,
        secret: String,
        created_at_secs: u64,
        expires_at_secs: u64,
        max_role: GroupRole,
        intended_joiner: Option<String>,
        origin: InviteOrigin,
        signed_link: Option<String>,
    ) {
        self.issued_invite_secrets.insert(secret.clone());
        self.issued_invites.insert(
            secret,
            IssuedInviteRecord {
                created_at_secs,
                expires_at_secs,
                max_role,
                consumed_by: None,
                consumed_at_ms: None,
                intended_joiner,
                origin,
                signed_link,
                base_roster_root: None,
            },
        );
    }

    /// #646 (D95): bind the roster root a v6 invite signed to its issued
    /// record, so the base-roster fetch can serve exactly that root to
    /// this invite's holder and nothing else. A no-op for an unknown
    /// secret.
    pub fn bind_issued_invite_base_roster_root(&mut self, secret: &str, root: Option<String>) {
        if let Some(record) = self.issued_invites.get_mut(secret) {
            record.base_roster_root = root;
        }
    }

    /// #469 E3: drop consumed/expired records. Called before the live-cap
    /// check at every mint.
    pub fn prune_issued_invites(&mut self, now_secs: u64) {
        self.issued_invites.retain(|secret, record| {
            let live = record.consumed_by.is_none()
                && (record.expires_at_secs == 0 || record.expires_at_secs > now_secs);
            if live {
                return true;
            }
            self.issued_invite_secrets.remove(secret);
            false
        });
    }

    /// #469 E3: unconsumed + unexpired record count (both origins).
    #[must_use]
    pub fn live_issued_invite_count(&self, now_secs: u64) -> usize {
        self.issued_invites
            .values()
            .filter(|record| {
                record.consumed_by.is_none()
                    && (record.expires_at_secs == 0 || record.expires_at_secs > now_secs)
            })
            .count()
    }

    /// #469 E3: newest unconsumed, unexpired, unaddressed CARD-origin
    /// record — the only shape a card read may republish.
    #[must_use]
    pub fn reusable_card_invite(&self, now_secs: u64) -> Option<&IssuedInviteRecord> {
        self.issued_invites
            .values()
            .filter(|record| {
                record.consumed_by.is_none()
                    && record.intended_joiner.is_none()
                    && matches!(record.origin, InviteOrigin::Card)
                    && (record.expires_at_secs == 0 || record.expires_at_secs > now_secs)
            })
            .max_by_key(|record| record.created_at_secs)
    }

    /// #469 A4: the intended joiner recorded for `secret`, if any — the
    /// authority compares it with `MemberJoined.member_agent_id` BEFORE
    /// consuming.
    #[must_use]
    pub fn issued_invite_intended_joiner(&self, secret: &str) -> Option<&str> {
        self.issued_invites
            .get(secret)
            .and_then(|record| record.intended_joiner.as_deref())
    }

    /// Consume a previously-recorded one-time invite for `member_agent_id`.
    ///
    /// Returns `Ok(())` only if the secret exists, has not already been
    /// consumed, has not expired, and the requested role is within the
    /// invite's role cap.
    pub fn consume_issued_invite(
        &mut self,
        secret: &str,
        member_agent_id: &str,
        requested_role: GroupRole,
        event_ts_ms: u64,
        now_ms: u64,
    ) -> Result<(), &'static str> {
        let Some(record) = self.issued_invites.get_mut(secret) else {
            return Err("invite_secret_unknown");
        };
        if record.consumed_by.is_some() {
            return Err("invite_secret_consumed");
        }
        if !record.max_role.at_least(requested_role) {
            return Err("invite_role_exceeds_cap");
        }
        let event_secs = event_ts_ms / 1_000;
        if event_secs.saturating_add(300) < record.created_at_secs {
            return Err("invite_event_before_creation");
        }
        if record.expires_at_secs != 0 {
            let now_secs = now_ms / 1_000;
            if event_secs > record.expires_at_secs || now_secs > record.expires_at_secs {
                return Err("invite_expired");
            }
        }
        record.consumed_by = Some(member_agent_id.to_string());
        record.consumed_at_ms = Some(now_ms);
        self.issued_invite_secrets.remove(secret);
        Ok(())
    }

    /// Add or update a member. If the member already exists, updates state to Active.
    pub fn add_member(
        &mut self,
        agent_id_hex: String,
        role: GroupRole,
        added_by: Option<String>,
        display_name: Option<String>,
    ) {
        self.add_member_with_kem(agent_id_hex, role, added_by, display_name, None);
    }

    /// Add or update a member, optionally recording their ML-KEM-768 public
    /// key for future secure-share delivery. If `kem_public_key_b64` is
    /// `Some`, it overwrites any previously-recorded value; `None` preserves
    /// the existing one.
    pub fn add_member_with_kem(
        &mut self,
        agent_id_hex: String,
        role: GroupRole,
        added_by: Option<String>,
        display_name: Option<String>,
        kem_public_key_b64: Option<String>,
    ) {
        let now = now_millis();
        let admission_revision = self.state_revision;
        let matching_live_or_banned: Vec<String> = self
            .members_v2
            .iter()
            .filter(|(k, m)| k.eq_ignore_ascii_case(&agent_id_hex) && !m.is_removed())
            .map(|(k, _)| k.clone())
            .collect();
        let target_key = match matching_live_or_banned.as_slice() {
            [only] => only.clone(),
            [] => agent_id_hex.clone(),
            _ => return,
        };
        self.members_v2
            .entry(target_key)
            .and_modify(|m| {
                // A row that returns to Active starts a fresh republication epoch: a
                // kept counter would refuse the member's every republication as stale.
                if m.state != GroupMemberState::Active {
                    m.note_readmission(admission_revision);
                }
                m.role = role;
                m.state = GroupMemberState::Active;
                m.updated_at = now;
                if let Some(dn) = display_name.clone() {
                    m.display_name = Some(dn);
                }
                if added_by.is_some() {
                    m.added_by = added_by.clone();
                }
                if let Some(ref k) = kem_public_key_b64 {
                    m.kem_public_key_b64 = Some(k.clone());
                }
            })
            .or_insert_with(|| GroupMember {
                agent_id: agent_id_hex,
                user_id: None,
                role,
                state: GroupMemberState::Active,
                display_name,
                joined_at: now,
                updated_at: now,
                added_by,
                removed_by: None,
                kem_public_key_b64,
                kem_key_sequence: None,
                kem_key_revision: Some(admission_revision),
                treekem_key_package_b64: None,
                treekem_key_package_hash: None,
                certificate: None,
                certificate_missing_since_ms: None,
                certificate_digest: None,
            });
    }

    /// Record a member's ML-KEM-768 public key without changing any other
    /// state. Used when we learn a key for an existing member via a later
    /// event (e.g. `JoinRequestCreated` after a stub was already seeded).
    pub fn set_member_kem_public_key(&mut self, agent_id_hex: &str, kem_public_key_b64: String) {
        if let Some(m) = self.members_v2.get_mut(agent_id_hex) {
            m.kem_public_key_b64 = Some(kem_public_key_b64);
            m.updated_at = now_millis();
        }
    }

    /// #1663: seat a verified republished KEM key on `agent_id_hex`'s
    /// Active row. `(state_revision, key_sequence)` is the frame's signed
    /// position: the install refuses a replay, a stale key, or a frame
    /// signed before the seat's admission (a position at or before the
    /// row's [`GroupMember::republish_position`]), exactly
    /// [`crate::groups::key_republish::validate_against_seat`]. The key and
    /// the position are local data — the roster root and the state hash
    /// do not hash them, so this install changes neither. Returns whether
    /// the row changed.
    pub fn install_republished_kem_key(
        &mut self,
        agent_id_hex: &str,
        kem_public_key_b64: &str,
        state_revision: u64,
        key_sequence: u64,
    ) -> bool {
        let Some(m) = self.members_v2.get_mut(agent_id_hex) else {
            return false;
        };
        if m.state != GroupMemberState::Active
            || (state_revision, key_sequence) <= m.republish_position()
        {
            return false;
        }
        m.kem_public_key_b64 = Some(kem_public_key_b64.to_string());
        m.kem_key_revision = Some(state_revision);
        m.kem_key_sequence = Some(key_sequence);
        m.updated_at = now_millis();
        true
    }

    /// Record the TreeKEM KeyPackage that binds a roster member to a ratchet
    /// tree leaf. Receivers use this before removal to avoid trusting a stale
    /// best-effort `AgentId -> leaf` map.
    pub fn set_member_treekem_key_package(
        &mut self,
        agent_id_hex: &str,
        treekem_key_package_b64: String,
    ) {
        if let Some(m) = self.members_v2.get_mut(agent_id_hex) {
            m.treekem_key_package_hash = Some(
                blake3::hash(treekem_key_package_b64.as_bytes())
                    .to_hex()
                    .to_string(),
            );
            m.treekem_key_package_b64 = Some(treekem_key_package_b64);
            m.updated_at = now_millis();
        }
    }
    /// Record only the committed KeyPackage hash when the package bytes are
    /// intentionally absent from an invite-derived roster.
    pub fn set_member_treekem_key_package_hash(
        &mut self,
        agent_id_hex: &str,
        treekem_key_package_hash: String,
    ) {
        if let Some(member) = self.members_v2.get_mut(agent_id_hex) {
            if member.treekem_key_package_hash.as_deref() != Some(&treekem_key_package_hash) {
                member.treekem_key_package_b64 = None;
            }
            member.treekem_key_package_hash = Some(treekem_key_package_hash);
            member.updated_at = now_millis();
        }
    }

    /// Resolve a unique member map key by ASCII case-insensitive match.
    /// Returns `None` when absent or when duplicate case variants exist.
    #[must_use]
    pub fn resolve_member_key(&self, agent_id_hex: &str) -> Option<&str> {
        resolve_member_key_in(&self.members_v2, agent_id_hex)
    }

    /// Mark a member as Removed (soft delete — entry retained for audit).
    pub fn remove_member(&mut self, agent_id_hex: &str, removed_by: Option<String>) {
        let keys: Vec<String> = self
            .members_v2
            .keys()
            .filter(|key| key.eq_ignore_ascii_case(agent_id_hex))
            .cloned()
            .collect();
        let now = now_millis();
        for key in keys {
            if let Some(m) = self.members_v2.get_mut(&key) {
                m.state = GroupMemberState::Removed;
                m.updated_at = now;
                m.removed_by = removed_by.clone();
            }
        }
    }

    /// Mark a member as Banned.
    pub fn ban_member(&mut self, agent_id_hex: &str, banned_by: Option<String>) {
        let now = now_millis();
        let existing_keys: Vec<String> = self
            .members_v2
            .keys()
            .filter(|key| key.eq_ignore_ascii_case(agent_id_hex))
            .cloned()
            .collect();
        if existing_keys.is_empty() {
            let canonical = agent_id_hex.to_ascii_lowercase();
            self.members_v2.insert(
                canonical.clone(),
                GroupMember {
                    agent_id: canonical,
                    user_id: None,
                    role: GroupRole::Guest,
                    state: GroupMemberState::Banned,
                    display_name: None,
                    joined_at: now,
                    updated_at: now,
                    added_by: None,
                    removed_by: banned_by,
                    kem_public_key_b64: None,
                    kem_key_sequence: None,
                    kem_key_revision: None,
                    treekem_key_package_b64: None,
                    treekem_key_package_hash: None,
                    certificate: None,
                    certificate_missing_since_ms: None,
                    certificate_digest: None,
                },
            );
        } else {
            for key in existing_keys {
                if let Some(m) = self.members_v2.get_mut(&key) {
                    m.state = GroupMemberState::Banned;
                    m.updated_at = now;
                    m.removed_by = banned_by.clone();
                }
            }
        }
    }

    /// Unban — transition Banned → Active (keeps current role).
    /// When a live (`Active`/`Pending`) case-variant row already exists,
    /// redundant `Banned` duplicates are transitioned to `Removed` so unban
    /// never creates two live rows. When multiple `Banned` variants exist with
    /// no live row, only the preferred key (lowercase exact match first) is
    /// activated and the duplicates are transitioned to `Removed`.
    pub fn unban_member(&mut self, agent_id_hex: &str) {
        let mut has_live = false;
        let mut banned_keys = Vec::new();
        for (key, m) in &self.members_v2 {
            if !key.eq_ignore_ascii_case(agent_id_hex) {
                continue;
            }
            match m.state {
                GroupMemberState::Banned => banned_keys.push(key.clone()),
                GroupMemberState::Removed => {}
                GroupMemberState::Active
                | GroupMemberState::Pending
                | GroupMemberState::Unknown => has_live = true,
            }
        }
        if banned_keys.is_empty() {
            return;
        }
        let preferred_lower = agent_id_hex.to_ascii_lowercase();
        let keep_key = if has_live {
            None
        } else {
            banned_keys
                .iter()
                .find(|k| k.as_str() == preferred_lower)
                .or_else(|| banned_keys.iter().find(|k| k.as_str() == agent_id_hex))
                .or_else(|| banned_keys.first())
                .cloned()
        };
        let revision = self.state_revision;
        let now = now_millis();
        for key in banned_keys {
            if let Some(m) = self.members_v2.get_mut(&key) {
                if keep_key.as_deref() == Some(key.as_str()) {
                    m.note_readmission(revision);
                    m.state = GroupMemberState::Active;
                } else {
                    m.state = GroupMemberState::Removed;
                }
                m.updated_at = now;
                m.removed_by = None;
            }
        }
    }

    /// Change a member's role. Caller must verify caller's authority first.
    pub fn set_member_role(&mut self, agent_id_hex: &str, role: GroupRole) {
        if let Some(key) = self.resolve_member_key(agent_id_hex).map(str::to_owned) {
            if let Some(m) = self.members_v2.get_mut(&key) {
                m.role = role;
                m.updated_at = now_millis();
            }
        }
    }

    /// Check that a member is present and Active.
    #[must_use]
    pub fn has_active_member(&self, agent_id_hex: &str) -> bool {
        self.resolve_member_key(agent_id_hex)
            .and_then(|k| self.members_v2.get(k))
            .is_some_and(GroupMember::is_active)
    }

    /// Legacy compat: true if active (matches old `has_member` semantics).
    #[must_use]
    pub fn has_member(&self, agent_id_hex: &str) -> bool {
        self.has_active_member(agent_id_hex)
    }

    /// True when at least one join request is still Pending.
    ///
    /// The authoritative pending view for the #369 leave routing: the
    /// roster's Pending entries are only a seeded mirror — a KEM-less join
    /// request seeds no roster entry, and reject/cancel clear the mirror via
    /// [`Self::clear_pending_joiner`] (PR #370 r2 blocker 1).
    #[must_use]
    pub fn has_pending_join_request(&self) -> bool {
        self.join_requests.values().any(JoinRequest::is_pending)
    }

    /// The local join's own-key marker: a Pending row that carries only the
    /// joiner's KEM key and has no live join request. Seat checks treat it
    /// as absent.
    #[must_use]
    pub(crate) fn join_seat_key_marker_only(&self, joiner_hex: &str) -> bool {
        if self.join_requests.values().any(|req| {
            req.requester_agent_id.eq_ignore_ascii_case(joiner_hex)
                && req.status == JoinRequestStatus::Pending
        }) {
            return false;
        }
        matches!(
            self.resolve_member_key(joiner_hex)
                .and_then(|key| self.members_v2.get(key)),
            Some(member)
                if member.state == GroupMemberState::Pending
                    && member.kem_public_key_b64.is_some()
                    && member.certificate.is_none()
                    && member.certificate_digest.is_none()
                    && member.treekem_key_package_b64.is_none()
                    && member.treekem_key_package_hash.is_none()
                    && member.added_by.is_none()
                    && member.removed_by.is_none()
        )
    }

    #[must_use]
    pub(crate) fn join_seat_key_marker_agents(&self) -> BTreeSet<String> {
        self.members_v2
            .keys()
            .filter(|agent| self.join_seat_key_marker_only(agent))
            .cloned()
            .collect()
    }

    #[must_use]
    pub(crate) fn sole_member_in_being_excluding_join_markers(&self, agent_hex: &str) -> bool {
        sole_member_in_being_excluding_join_markers(
            &self.members_v2,
            agent_hex,
            &self.join_seat_key_marker_agents(),
        )
    }

    /// Clear the requester's Pending roster mirror when their join request
    /// resolves as rejected or cancelled.
    ///
    /// Marks the entry Removed (audit-retained, `removed_by` set) only when
    /// it is still Pending — an already-active member is never touched.
    /// Returns whether a mirror was cleared. Without this, a stale Pending
    /// entry would keep the sole admin's group undeletable forever (#369
    /// re-created; PR #370 r2 blocker 1).
    pub fn clear_pending_joiner(&mut self, requester_hex: &str, by: Option<String>) -> bool {
        let is_pending_mirror = self
            .members_v2
            .get(requester_hex)
            .is_some_and(|m| m.state == GroupMemberState::Pending);
        if is_pending_mirror {
            self.remove_member(requester_hex, by);
        }
        is_pending_mirror
    }

    /// Returns the caller's effective role if they are an active member.
    #[must_use]
    pub fn caller_role(&self, agent_id_hex: &str) -> Option<GroupRole> {
        self.resolve_member_key(agent_id_hex)
            .and_then(|k| self.members_v2.get(k))
            .filter(|m| m.is_active())
            .map(|m| m.role)
    }

    /// Returns true if the agent is currently banned.
    #[must_use]
    pub fn is_banned(&self, agent_id_hex: &str) -> bool {
        self.members_v2
            .iter()
            .any(|(key, m)| key.eq_ignore_ascii_case(agent_id_hex) && m.is_banned())
    }

    /// Set a display name for a member. Member must exist.
    pub fn set_display_name(&mut self, agent_id_hex: &str, name: String) {
        if let Some(m) = self.members_v2.get_mut(agent_id_hex) {
            m.display_name = Some(name);
            m.updated_at = now_millis();
        }
    }

    /// Get a member's display name, falling back to truncated agent ID.
    #[must_use]
    pub fn display_name(&self, agent_id_hex: &str) -> String {
        if let Some(m) = self.members_v2.get(agent_id_hex) {
            if let Some(dn) = &m.display_name {
                return dn.clone();
            }
        }
        if agent_id_hex.len() >= 8 {
            format!("{}…", &agent_id_hex[..8])
        } else {
            agent_id_hex.to_string()
        }
    }

    /// Iterator over currently active members.
    pub fn active_members(&self) -> impl Iterator<Item = &GroupMember> {
        self.members_v2.values().filter(|m| m.is_active())
    }

    /// Count of currently active members.
    #[must_use]
    pub fn active_member_count(&self) -> usize {
        self.active_members().count()
    }

    /// Count of currently active Admins (including legacy Owner).
    #[must_use]
    pub fn active_admin_count(&self) -> usize {
        self.members_v2
            .values()
            .filter(|m| m.is_active() && m.role.at_least(GroupRole::Admin))
            .count()
    }

    /// Active legacy Owner's agent hex, if one exists.
    #[must_use]
    pub fn owner_agent_id(&self) -> Option<String> {
        self.members_v2
            .values()
            .find(|m| m.is_active() && m.role == GroupRole::Owner)
            .map(|m| m.agent_id.clone())
    }

    /// The owner agent id advertised on [`GroupCard::owner_agent_id`]: the
    /// active legacy Owner if present, otherwise the group creator.
    #[must_use]
    pub fn card_owner_agent_id(&self) -> String {
        self.owner_agent_id()
            .unwrap_or_else(|| hex::encode(self.creator.as_bytes()))
    }

    /// Default chat topic for the group ("general" room).
    #[must_use]
    pub fn general_chat_topic(&self) -> String {
        format!("{}/general", self.chat_topic_prefix)
    }

    /// Build a shareable discoverable `GroupCard` from this group's state.
    /// Returns None if the group is `Hidden`.
    ///
    /// The returned card carries the Phase D.3 state-commit binding
    /// (`revision`, `state_hash`, `prev_state_hash`, `issued_at`,
    /// `expires_at`, `withdrawn`) but is **unsigned**. Callers with the
    /// authority's keypair should call `GroupCard::sign` before
    /// publishing to turn it into a verifiable public artifact.
    #[must_use]
    pub fn to_group_card(&self) -> Option<GroupCard> {
        self.to_group_card_at(now_millis())
    }

    /// Like [`Self::to_group_card`] with an explicit timestamp.
    #[must_use]
    pub fn to_group_card_at(&self, issued_at: u64) -> Option<GroupCard> {
        if self.policy.discoverability == GroupDiscoverability::Hidden && !self.withdrawn {
            return None;
        }
        let owner = self.card_owner_agent_id();
        let expires_at =
            issued_at.saturating_add(state_commit::DEFAULT_CARD_TTL_SECS.saturating_mul(1_000));
        let group_id = self.stable_group_id().to_string();
        let creation_nonce = self.genesis.as_ref().and_then(|g| {
            if state_commit::GroupGenesis::derive_group_id(
                &owner,
                self.created_at,
                &g.creation_nonce,
            )
            .eq_ignore_ascii_case(&group_id)
            {
                Some(g.creation_nonce.clone())
            } else {
                None
            }
        });
        Some(GroupCard {
            group_id,
            name: self.name.clone(),
            description: self.description.clone(),
            avatar_url: self.avatar_url.clone(),
            banner_url: self.banner_url.clone(),
            tags: self.tags.clone(),
            policy_summary: GroupPolicySummary::from(&self.policy),
            owner_agent_id: owner,
            admin_count: self.active_admin_count() as u32,
            member_count: self.active_member_count() as u32,
            created_at: self.created_at,
            updated_at: self.updated_at,
            request_access_enabled: self.policy.admission == GroupAdmission::RequestAccess,
            metadata_topic: Some(self.metadata_topic.clone()),
            revision: self.state_revision,
            state_hash: self.state_hash.clone(),
            prev_state_hash: self.prev_state_hash.clone(),
            issued_at,
            expires_at,
            authority_agent_id: String::new(),
            authority_public_key: String::new(),
            withdrawn: self.withdrawn,
            signature: String::new(),
            delegation: None,
            delegation_floor: None,
            creation_nonce,
        })
    }

    /// Build and sign a `GroupCard` in one step.
    ///
    /// Attaches the owner's active `delegation_floor` (when signed by the
    /// owner within `delegation_floor_until`) or the admin's persisted
    /// `card_delegation` (when signed by a non-owner admin on a non-owner-axis
    /// group).
    pub fn to_signed_group_card(
        &self,
        keypair: &AgentKeypair,
    ) -> Result<Option<GroupCard>, state_commit::ApplyError> {
        self.to_signed_group_card_at(keypair, now_millis())
    }

    /// Like [`Self::to_signed_group_card`] with an explicit timestamp.
    pub fn to_signed_group_card_at(
        &self,
        keypair: &AgentKeypair,
        now_ms: u64,
    ) -> Result<Option<GroupCard>, state_commit::ApplyError> {
        let Some(mut card) = self.to_group_card_at(now_ms) else {
            return Ok(None);
        };
        let signer_hex = hex::encode(keypair.agent_id().as_bytes());
        if signer_hex.eq_ignore_ascii_case(&card.owner_agent_id) {
            if let (Some(floor), Some(until)) = (self.delegation_floor, self.delegation_floor_until)
            {
                if floor > 0 && floor <= card.revision && now_ms < until {
                    card.delegation_floor = Some(floor);
                }
            }
        } else if !card.withdrawn {
            card.delegation = self.live_card_delegation(&signer_hex, now_ms).cloned();
        }
        card.sign(keypair)?;
        Ok(Some(card))
    }

    /// The owner's delegation that lets `signer_hex` sign this group's card
    /// at `now_ms`.
    fn live_card_delegation(&self, signer_hex: &str, now_ms: u64) -> Option<&CardDelegation> {
        if self.policy.admission.owner_certified_user_id().is_some()
            || matches!(self.policy.admission, policy::GroupAdmission::Unknown)
        {
            return None;
        }
        self.card_delegation.as_ref().filter(|del| {
            del.delegate_agent_id.eq_ignore_ascii_case(signer_hex)
                && del.group_id.eq_ignore_ascii_case(self.stable_group_id())
                && del
                    .owner_agent_id
                    .eq_ignore_ascii_case(&self.card_owner_agent_id())
                && del.granted_at_revision <= self.state_revision
                && now_ms < del.expires_at
        })
    }

    /// What `signer_hex` is to this group when it signs a card at `now_ms`.
    /// Only the first two roles publish a card on a public topic.
    #[must_use]
    pub(crate) fn card_signer_role(&self, signer_hex: &str, now_ms: u64) -> CardSignerRole {
        if self.card_owner_agent_id().eq_ignore_ascii_case(signer_hex) {
            return CardSignerRole::Owner;
        }
        match self
            .members_v2
            .values()
            .find(|m| m.is_active() && m.agent_id.eq_ignore_ascii_case(signer_hex))
        {
            None => CardSignerRole::NonMember,
            Some(m) if !m.role.at_least(GroupRole::Admin) => CardSignerRole::Member,
            Some(_) if self.live_card_delegation(signer_hex, now_ms).is_some() => {
                CardSignerRole::DelegatedAdmin
            }
            Some(_) => CardSignerRole::UndelegatedAdmin,
        }
    }
}

/// What the signer of a group card is to the group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CardSignerRole {
    /// The owner the card advertises.
    Owner,
    /// An active admin that holds a live delegation from the owner.
    DelegatedAdmin,
    /// An active admin with no live delegation.
    UndelegatedAdmin,
    /// Any other active member.
    Member,
    /// Not an active member, for example the holder of an imported card.
    NonMember,
}

impl CardSignerRole {
    /// Whether receivers can prove this signer's authority from the card.
    #[must_use]
    pub(crate) fn may_publish(self) -> bool {
        matches!(self, Self::Owner | Self::DelegatedAdmin)
    }
}

pub(crate) fn sender_is_active_group_authority<'a>(
    groups: impl IntoIterator<Item = &'a GroupInfo>,
    local_agent_hex: &str,
    sender_hex: &str,
) -> bool {
    groups.into_iter().any(|group| {
        !group.withdrawn
            && group
                .members_v2
                .get(local_agent_hex)
                .is_some_and(GroupMember::is_active)
            && group
                .members_v2
                .get(sender_hex)
                .is_some_and(|member| member.is_active() && member.role.at_least(GroupRole::Admin))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agent(n: u8) -> AgentId {
        AgentId([n; 32])
    }

    #[test]
    fn test_group_info_new_seeds_admin() {
        let info = GroupInfo::new(
            "Test Group".to_string(),
            "A test".to_string(),
            agent(1),
            "aabb".repeat(8),
        );
        let creator_hex = hex::encode([1u8; 32]);
        let admin = info.members_v2.get(&creator_hex).unwrap();
        assert_eq!(admin.role, GroupRole::Admin);
        assert!(admin.is_active());
        assert_eq!(info.policy, GroupPolicy::default());
        assert_eq!(info.active_member_count(), 1);
    }

    #[test]
    fn active_owner_or_admin_is_revocation_snapshot_authority_1116() {
        let mut group = GroupInfo::new(
            "Revocation".to_string(),
            String::new(),
            agent(1),
            "aabb".repeat(8),
        );
        let local = hex::encode([1u8; 32]);
        let admin = hex::encode([2u8; 32]);
        let member = hex::encode([3u8; 32]);
        let outsider = hex::encode([4u8; 32]);
        let owner = hex::encode([5u8; 32]);
        let moderator = hex::encode([6u8; 32]);
        group.add_member(admin.clone(), GroupRole::Admin, None, None);
        group.add_member(member.clone(), GroupRole::Member, None, None);
        group.add_member(moderator.clone(), GroupRole::Moderator, None, None);
        group.members_v2.insert(
            owner.clone(),
            GroupMember::new_owner(owner.clone(), None, 0),
        );

        assert!(sender_is_active_group_authority([&group], &local, &admin));
        assert!(sender_is_active_group_authority([&group], &local, &local));
        assert!(sender_is_active_group_authority([&group], &local, &owner));
        assert!(!sender_is_active_group_authority([&group], &local, &member));
        assert!(!sender_is_active_group_authority(
            [&group],
            &local,
            &moderator
        ));
        assert!(!sender_is_active_group_authority(
            [&group],
            &local,
            &outsider
        ));
        assert!(!sender_is_active_group_authority(
            [&group],
            &outsider,
            &admin
        ));

        group.members_v2.get_mut(&admin).expect("admin").state = GroupMemberState::Removed;
        assert!(!sender_is_active_group_authority([&group], &local, &admin));
        group.members_v2.get_mut(&admin).expect("admin").state = GroupMemberState::Active;

        group.withdrawn = true;
        assert!(!sender_is_active_group_authority([&group], &local, &admin));
        assert!(!sender_is_active_group_authority([&group], &local, &owner));
    }

    #[test]
    fn seal_commit_retains_verifiable_history() {
        let mut info = GroupInfo::new("Test".into(), String::new(), agent(1), "aabb".repeat(8));
        let kp = crate::identity::AgentKeypair::generate().unwrap();
        assert!(
            info.commit_log.is_empty(),
            "fresh group has no retained commits"
        );

        let c1 = info.seal_commit(&kp, 1_000).unwrap();
        info.add_member(
            hex::encode([2u8; 32]),
            GroupRole::Member,
            Some("alice".into()),
            None,
        );
        let c2 = info.seal_commit(&kp, 2_000).unwrap();

        assert_eq!(
            info.commit_log.len(),
            2,
            "each seal retains exactly one entry"
        );
        assert_eq!(info.commit_log[0].commit.revision, c1.revision);
        assert_eq!(info.commit_log[1].commit.revision, c2.revision);
        assert!(c2.revision > c1.revision, "revisions are monotonic");

        for entry in &info.commit_log {
            assert!(
                entry.roster_root_consistent(),
                "retained entry must re-derive its signed roster_root"
            );
        }
        assert!(
            info.commit_log[1]
                .roster
                .contains_key(&hex::encode([2u8; 32])),
            "newly added member must appear in the latest retained projection"
        );
    }

    #[test]
    fn seal_withdrawal_rejects_non_admin_without_mutating_local_state() {
        let admin = crate::identity::AgentKeypair::generate().unwrap();
        let outsider = crate::identity::AgentKeypair::generate().unwrap();
        let mut info = GroupInfo::with_policy(
            "Test".into(),
            String::new(),
            admin.agent_id(),
            "aabb".repeat(8),
            GroupPolicyPreset::PublicRequestSecure.to_policy(),
        );
        let before = serde_json::to_string(&info).expect("snapshot serializes");

        let err = info.seal_withdrawal(&outsider, 1_000).unwrap_err();

        assert!(matches!(err, state_commit::ApplyError::Unauthorized { .. }));
        assert_eq!(
            serde_json::to_string(&info).expect("snapshot serializes"),
            before,
            "failed withdrawal authorization must leave local group state untouched"
        );
        assert!(!info.withdrawn);
    }

    #[test]
    fn seal_withdrawal_success_clears_shared_secret() {
        let admin = crate::identity::AgentKeypair::generate().unwrap();
        let mut info = GroupInfo::with_policy(
            "Test".into(),
            String::new(),
            admin.agent_id(),
            "aabb".repeat(8),
            GroupPolicyPreset::PublicRequestSecure.to_policy(),
        );
        assert!(
            info.shared_secret.is_some(),
            "secure group starts with GSS key material"
        );

        let commit = info.seal_withdrawal(&admin, 1_000).unwrap();

        assert!(commit.withdrawn);
        assert!(info.withdrawn);
        assert_eq!(info.state_hash, commit.state_hash);
        assert!(
            info.shared_secret.is_none(),
            "successful withdrawal must leave the terminal GroupInfo keyless"
        );
        assert!(info.secure_message_key().is_none());
    }

    #[test]
    fn test_display_name_fallback() {
        let mut info = GroupInfo::new(
            "Test".to_string(),
            String::new(),
            agent(1),
            "aabb".repeat(8),
        );
        let creator_hex = hex::encode([1u8; 32]);
        let name = info.display_name(&creator_hex);
        assert!(name.ends_with('…'));

        info.set_display_name(&creator_hex, "Alice".to_string());
        assert_eq!(info.display_name(&creator_hex), "Alice");
    }

    #[test]
    fn test_add_and_remove_member() {
        let mut info = GroupInfo::new(
            "Test".to_string(),
            String::new(),
            agent(1),
            "aabb".repeat(8),
        );
        let bob_hex = hex::encode([2u8; 32]);
        info.add_member(
            bob_hex.clone(),
            GroupRole::Member,
            Some("alice".into()),
            None,
        );
        assert!(info.has_active_member(&bob_hex));
        assert_eq!(info.active_member_count(), 2);

        info.remove_member(&bob_hex, Some("alice".into()));
        assert!(!info.has_active_member(&bob_hex));
        assert_eq!(info.active_member_count(), 1);
    }

    #[test]
    fn leave_disposition_sole_member_requires_the_leaver() {
        let mut info = GroupInfo::new("T".into(), String::new(), agent(1), "aa".repeat(16));
        let creator_hex = hex::encode([1u8; 32]);
        assert_eq!(
            leave_disposition(&info, &creator_hex),
            LeaveDisposition::SoleMemberDelete
        );
        assert_eq!(
            leave_disposition(&info, &hex::encode([9u8; 32])),
            LeaveDisposition::Proceed
        );

        let bob_hex = hex::encode([2u8; 32]);
        info.add_member(
            bob_hex.clone(),
            GroupRole::Member,
            Some(creator_hex.clone()),
            None,
        );
        assert_eq!(
            leave_disposition(&info, &creator_hex),
            LeaveDisposition::LastAdminBlocked
        );
        assert_eq!(
            leave_disposition(&info, &bob_hex),
            LeaveDisposition::Proceed
        );
    }

    #[test]
    fn leave_disposition_ignores_retained_inactive_entries() {
        let mut info = GroupInfo::new("T".into(), String::new(), agent(1), "aa".repeat(16));
        let creator_hex = hex::encode([1u8; 32]);
        let bob_hex = hex::encode([2u8; 32]);
        info.add_member(
            bob_hex.clone(),
            GroupRole::Member,
            Some(creator_hex.clone()),
            None,
        );
        info.remove_member(&bob_hex, Some(creator_hex.clone()));
        assert_eq!(
            info.members_v2.len(),
            2,
            "removed entry is retained for audit"
        );
        assert_eq!(
            leave_disposition(&info, &creator_hex),
            LeaveDisposition::SoleMemberDelete
        );
    }

    #[test]
    fn leave_disposition_routes_each_roster_shape() {
        let creator_hex = hex::encode([1u8; 32]);
        let bob_hex = hex::encode([2u8; 32]);

        let sole = GroupInfo::new("T".into(), String::new(), agent(1), "aa".repeat(16));
        assert_eq!(
            leave_disposition(&sole, &creator_hex),
            LeaveDisposition::SoleMemberDelete
        );

        let mut pair = sole.clone();
        pair.add_member(
            bob_hex.clone(),
            GroupRole::Member,
            Some(creator_hex.clone()),
            None,
        );
        assert_eq!(
            leave_disposition(&pair, &bob_hex),
            LeaveDisposition::Proceed
        );
        assert_eq!(
            leave_disposition(&pair, &creator_hex),
            LeaveDisposition::LastAdminBlocked
        );
    }

    #[test]
    fn leave_disposition_pending_joiner_blocks_sole_member_delete() {
        let mut info = GroupInfo::new("T".into(), String::new(), agent(1), "aa".repeat(16));
        let creator_hex = hex::encode([1u8; 32]);
        let joiner_hex = hex::encode([3u8; 32]);

        info.join_requests.insert(
            "req-1".to_string(),
            JoinRequest::new("aa".repeat(16), joiner_hex.clone(), None, 1_000),
        );
        assert!(
            !info.members_v2.contains_key(&joiner_hex),
            "KEM-less request seeds no roster mirror"
        );
        assert_eq!(
            leave_disposition(&info, &creator_hex),
            LeaveDisposition::PendingJoinBlocked
        );

        info.add_member(
            joiner_hex.clone(),
            GroupRole::Member,
            Some(creator_hex.clone()),
            None,
        );
        info.members_v2
            .get_mut(&joiner_hex)
            .expect("joiner entry")
            .state = GroupMemberState::Pending;
        assert_eq!(
            leave_disposition(&info, &creator_hex),
            LeaveDisposition::PendingJoinBlocked
        );

        let bob_hex = hex::encode([2u8; 32]);
        let mut pair = info.clone();
        pair.add_member(bob_hex, GroupRole::Member, Some(creator_hex.clone()), None);
        assert_eq!(
            leave_disposition(&pair, &creator_hex),
            LeaveDisposition::LastAdminBlocked
        );

        if let Some(req) = info.join_requests.get_mut("req-1") {
            req.status = JoinRequestStatus::Rejected;
        }
        assert!(info.clear_pending_joiner(&joiner_hex, Some(creator_hex.clone())));
        assert_eq!(
            leave_disposition(&info, &creator_hex),
            LeaveDisposition::SoleMemberDelete
        );
    }

    #[test]
    fn issue2935_member_lookup_matches_non_canonical_key_for_sole_owner() {
        let creator_hex = hex::encode([0xabu8; 32]);
        let creator_upper = creator_hex.to_ascii_uppercase();
        assert_ne!(creator_upper, creator_hex);

        let mut info = GroupInfo::new("T".into(), String::new(), agent(0xab), "aa".repeat(16));
        let mut owner = info.members_v2.remove(&creator_hex).expect("creator entry");
        owner.role = GroupRole::Owner;
        owner.agent_id = creator_upper.clone();
        info.members_v2.insert(creator_upper, owner);

        assert!(info.has_active_member(&creator_hex));
        assert_eq!(info.caller_role(&creator_hex), Some(GroupRole::Owner));
        assert_eq!(
            leave_disposition(&info, &creator_hex),
            LeaveDisposition::SoleMemberDelete
        );
    }

    #[test]
    fn cross_agent_key_mismatch_never_grants_role_or_removes_other_member() {
        let alice_hex = hex::encode([0xabu8; 32]);
        let bob_hex = hex::encode([0xcdu8; 32]);
        let mut info = GroupInfo::new("T".into(), String::new(), agent(0xab), "aa".repeat(16));
        let alice = info.members_v2.get_mut(&alice_hex).expect("alice entry");
        alice.role = GroupRole::Owner;
        alice.agent_id = bob_hex.clone();

        assert!(!info.has_active_member(&bob_hex));
        assert_eq!(info.caller_role(&bob_hex), None);
        info.remove_member(&bob_hex, Some(bob_hex.clone()));
        assert!(info.has_active_member(&alice_hex));
        assert_eq!(info.caller_role(&alice_hex), Some(GroupRole::Owner));
    }

    #[test]
    fn duplicate_case_variant_entries_fail_closed_and_remove_all() {
        let lower = hex::encode([0xabu8; 32]);
        let upper = lower.to_ascii_uppercase();
        assert_ne!(lower, upper);

        let mut banned_dup =
            GroupInfo::new("T".into(), String::new(), agent(0xab), "aa".repeat(16));
        let mut shadow = banned_dup
            .members_v2
            .get(&lower)
            .expect("creator entry")
            .clone();
        shadow.role = GroupRole::Owner;
        shadow.state = GroupMemberState::Active;
        shadow.agent_id = upper.clone();
        banned_dup.ban_member(&lower, Some(lower.clone()));
        banned_dup.members_v2.insert(upper.clone(), shadow.clone());

        assert!(!banned_dup.has_active_member(&lower));
        assert!(!banned_dup.has_active_member(&upper));
        assert_eq!(banned_dup.caller_role(&lower), None);
        assert_eq!(banned_dup.caller_role(&upper), None);
        assert!(banned_dup.is_banned(&lower));
        assert!(banned_dup.is_banned(&upper));

        let mut removed_dup =
            GroupInfo::new("T".into(), String::new(), agent(0xab), "bb".repeat(16));
        removed_dup.remove_member(&lower, Some(lower.clone()));
        removed_dup.members_v2.insert(upper.clone(), shadow);

        assert!(removed_dup.has_active_member(&lower));
        assert!(removed_dup.has_active_member(&upper));
        assert_eq!(removed_dup.caller_role(&lower), Some(GroupRole::Owner));
        assert_eq!(removed_dup.caller_role(&upper), Some(GroupRole::Owner));

        removed_dup.remove_member(&lower, Some(lower.clone()));
        assert!(removed_dup.members_v2[&lower].is_removed());
        assert!(removed_dup.members_v2[&upper].is_removed());

        let mut rejoin = GroupInfo::new("T".into(), String::new(), agent(0xab), "dd".repeat(16));
        let mut old_removed = rejoin.members_v2.remove(&lower).expect("creator entry");
        old_removed.state = GroupMemberState::Removed;
        old_removed.agent_id = upper.clone();
        rejoin.members_v2.insert(upper.clone(), old_removed);
        rejoin.add_member(lower.clone(), GroupRole::Member, None, None);
        assert_eq!(rejoin.members_v2.len(), 2);
        assert!(rejoin.members_v2[&upper].is_removed());
        assert!(rejoin.members_v2[&lower].is_active());
        assert!(rejoin.has_active_member(&lower));
        assert_eq!(rejoin.resolve_member_key(&lower), Some(lower.as_str()));

        let mut single_upper =
            GroupInfo::new("T".into(), String::new(), agent(0xab), "cc".repeat(16));
        let mut owner = single_upper
            .members_v2
            .remove(&lower)
            .expect("creator entry");
        owner.role = GroupRole::Owner;
        owner.agent_id = upper.clone();
        single_upper.members_v2.insert(upper.clone(), owner);
        single_upper.ban_member(&lower, Some(lower.clone()));
        assert_eq!(single_upper.members_v2.len(), 1);
        assert!(single_upper.is_banned(&lower));
        assert!(single_upper.is_banned(&upper));
    }

    #[test]
    fn case_variant_unban_and_set_role_match_resolver_semantics() {
        let lower = hex::encode([0xabu8; 32]);
        let upper = lower.to_ascii_uppercase();
        assert_ne!(lower, upper);

        let mut info = GroupInfo::new("T".into(), String::new(), agent(0xab), "aa".repeat(16));
        let mut owner = info.members_v2.remove(&lower).expect("creator entry");
        owner.role = GroupRole::Member;
        owner.agent_id = upper.clone();
        info.members_v2.insert(upper.clone(), owner);

        info.set_member_role(&lower, GroupRole::Admin);
        assert_eq!(info.caller_role(&lower), Some(GroupRole::Admin));
        assert_eq!(info.members_v2[&upper].role, GroupRole::Admin);

        info.ban_member(&lower, Some(lower.clone()));
        assert!(info.is_banned(&lower));
        info.unban_member(&lower);
        assert!(!info.is_banned(&lower));
        assert!(!info.is_banned(&upper));
        assert!(info.members_v2[&upper].is_active());

        let mut dup = info.clone();
        let mut shadow = dup.members_v2[&upper].clone();
        shadow.agent_id = lower.clone();
        shadow.role = GroupRole::Member;
        dup.members_v2.insert(lower.clone(), shadow);
        dup.set_member_role(&lower, GroupRole::Owner);
        assert_eq!(dup.members_v2[&lower].role, GroupRole::Member);
        assert_eq!(dup.members_v2[&upper].role, GroupRole::Admin);
    }

    #[test]
    fn unban_member_collapses_duplicate_case_variants() {
        let lower = hex::encode([0xabu8; 32]);
        let upper = lower.to_ascii_uppercase();
        assert_ne!(lower, upper);

        // {lower: Active, UPPER: Banned} -> {lower: Active, UPPER: Removed}
        let mut active_and_banned =
            GroupInfo::new("T".into(), String::new(), agent(0xab), "aa".repeat(16));
        let mut banned_upper = active_and_banned.members_v2[&lower].clone();
        banned_upper.agent_id = upper.clone();
        banned_upper.state = GroupMemberState::Banned;
        banned_upper.role = GroupRole::Guest;
        active_and_banned
            .members_v2
            .insert(upper.clone(), banned_upper);

        active_and_banned.unban_member(&lower);
        assert!(active_and_banned.members_v2[&lower].is_active());
        assert!(active_and_banned.members_v2[&upper].is_removed());
        assert!(!active_and_banned.is_banned(&lower));
        assert!(active_and_banned.has_active_member(&lower));
        assert_eq!(
            active_and_banned.resolve_member_key(&lower),
            Some(lower.as_str())
        );

        // {lower: Banned, UPPER: Banned} -> {lower: Active, UPPER: Removed}
        let mut both_banned =
            GroupInfo::new("T".into(), String::new(), agent(0xab), "bb".repeat(16));
        both_banned.members_v2.get_mut(&lower).expect("lower").state = GroupMemberState::Banned;
        let mut banned_upper = both_banned.members_v2[&lower].clone();
        banned_upper.agent_id = upper.clone();
        both_banned.members_v2.insert(upper.clone(), banned_upper);

        both_banned.unban_member(&upper);
        assert!(both_banned.members_v2[&lower].is_active());
        assert!(both_banned.members_v2[&upper].is_removed());
        assert!(!both_banned.is_banned(&lower));
        assert!(both_banned.has_active_member(&lower));
        assert_eq!(both_banned.resolve_member_key(&upper), Some(lower.as_str()));
    }

    #[test]
    fn add_member_with_kem_ignores_exact_removed_when_non_canonical_row_exists() {
        let lower = hex::encode([0xabu8; 32]);
        let upper = lower.to_ascii_uppercase();
        assert_ne!(lower, upper);

        for existing_state in [
            GroupMemberState::Active,
            GroupMemberState::Pending,
            GroupMemberState::Banned,
        ] {
            let mut info = GroupInfo::new("T".into(), String::new(), agent(0xab), "aa".repeat(16));
            info.members_v2.get_mut(&lower).expect("lower").state = GroupMemberState::Removed;
            let mut upper_row = info.members_v2[&lower].clone();
            upper_row.agent_id = upper.clone();
            upper_row.state = existing_state;
            info.members_v2.insert(upper.clone(), upper_row);

            info.add_member_with_kem(
                lower.clone(),
                GroupRole::Member,
                None,
                None,
                Some("kem-key".into()),
            );

            assert!(info.members_v2[&lower].is_removed());
            assert!(info.members_v2[&upper].is_active());
            assert_eq!(
                info.members_v2[&upper].kem_public_key_b64.as_deref(),
                Some("kem-key")
            );
            assert!(info.has_active_member(&lower));
            assert_eq!(info.resolve_member_key(&lower), Some(upper.as_str()));
        }
    }

    #[test]
    fn sole_member_in_being_matches_map_key_not_agent_id() {
        let alice_hex = hex::encode([0xabu8; 32]);
        let bob_hex = hex::encode([0xcdu8; 32]);
        let mut info = GroupInfo::new("T".into(), String::new(), agent(0xab), "aa".repeat(16));
        info.members_v2
            .get_mut(&alice_hex)
            .expect("alice entry")
            .agent_id = bob_hex.clone();

        assert!(sole_member_in_being(&info.members_v2, &alice_hex));
        assert!(sole_member_in_being(
            &info.members_v2,
            &alice_hex.to_ascii_uppercase()
        ));
        assert!(!sole_member_in_being(&info.members_v2, &bob_hex));

        let upper = alice_hex.to_ascii_uppercase();
        let mut banned_and_active = BTreeMap::new();
        let mut banned_row = info.members_v2[&alice_hex].clone();
        banned_row.state = GroupMemberState::Banned;
        banned_row.agent_id = alice_hex.clone();
        let mut active_row = info.members_v2[&alice_hex].clone();
        active_row.state = GroupMemberState::Active;
        active_row.agent_id = upper.clone();
        banned_and_active.insert(alice_hex.clone(), banned_row);
        banned_and_active.insert(upper.clone(), active_row);
        assert!(!sole_member_in_being(&banned_and_active, &alice_hex));
        assert!(!sole_member_in_being_excluding_join_markers(
            &banned_and_active,
            &alice_hex,
            &BTreeSet::new(),
        ));
    }

    #[test]
    fn issue2936_moderator_can_leave_when_owner_or_admin_remains() {
        let owner_hex = hex::encode([1u8; 32]);
        let mod_hex = hex::encode([2u8; 32]);

        let mut with_owner = GroupInfo::new("T".into(), String::new(), agent(1), "aa".repeat(16));
        with_owner.set_member_role(&owner_hex, GroupRole::Owner);
        with_owner.add_member(
            mod_hex.clone(),
            GroupRole::Moderator,
            Some(owner_hex.clone()),
            None,
        );
        assert_eq!(
            leave_disposition(&with_owner, &mod_hex),
            LeaveDisposition::Proceed
        );
        assert_eq!(
            leave_disposition(&with_owner, &owner_hex),
            LeaveDisposition::LastAdminBlocked
        );

        let mut with_admin = with_owner.clone();
        with_admin.set_member_role(&owner_hex, GroupRole::Admin);
        assert_eq!(
            leave_disposition(&with_admin, &mod_hex),
            LeaveDisposition::Proceed
        );
    }

    #[test]
    fn clear_pending_joiner_never_touches_active_members() {
        let mut info = GroupInfo::new("T".into(), String::new(), agent(1), "aa".repeat(16));
        let creator_hex = hex::encode([1u8; 32]);
        let bob_hex = hex::encode([2u8; 32]);
        info.add_member(
            bob_hex.clone(),
            GroupRole::Member,
            Some(creator_hex.clone()),
            None,
        );

        assert!(
            !info.clear_pending_joiner(&bob_hex, Some(creator_hex)),
            "an active member is not a pending mirror"
        );
        assert!(
            info.has_active_member(&bob_hex),
            "active member must survive a stray cleanup call"
        );
    }

    #[test]
    fn seal_withdrawal_allows_sole_member_regardless_of_role() {
        let admin = crate::identity::AgentKeypair::generate().unwrap();
        let mut info = GroupInfo::with_policy(
            "T".into(),
            String::new(),
            admin.agent_id(),
            "aa".repeat(16),
            GroupPolicyPreset::PublicRequestSecure.to_policy(),
        );
        let admin_hex = hex::encode(admin.agent_id().as_bytes());
        info.set_member_role(&admin_hex, GroupRole::Member);
        info.recompute_state_hash();

        let commit = info.seal_withdrawal(&admin, 1_000).unwrap();
        assert!(commit.withdrawn);
        assert!(info.withdrawn);

        let other = crate::identity::AgentKeypair::generate().unwrap();
        let other_hex = hex::encode(other.agent_id().as_bytes());
        let mut info = GroupInfo::with_policy(
            "T".into(),
            String::new(),
            admin.agent_id(),
            "aa".repeat(16),
            GroupPolicyPreset::PublicRequestSecure.to_policy(),
        );
        info.set_member_role(&admin_hex, GroupRole::Member);
        info.add_member(
            other_hex.clone(),
            GroupRole::Member,
            Some(admin_hex.clone()),
            None,
        );
        info.recompute_state_hash();
        let err = info.seal_withdrawal(&other, 1_000).unwrap_err();
        assert!(matches!(err, state_commit::ApplyError::Unauthorized { .. }));
        assert!(
            !info.withdrawn,
            "rejected withdrawal leaves state untouched"
        );
    }

    #[test]
    fn test_ban_unban() {
        let mut info = GroupInfo::new("T".into(), "".into(), agent(1), "aa".repeat(16));
        let hex_b = hex::encode([2u8; 32]);
        info.add_member(hex_b.clone(), GroupRole::Member, None, None);
        info.ban_member(&hex_b, Some("alice".into()));
        assert!(info.is_banned(&hex_b));
        assert!(!info.has_active_member(&hex_b));
        info.unban_member(&hex_b);
        assert!(info.has_active_member(&hex_b));
        assert!(!info.is_banned(&hex_b));
    }

    #[test]
    fn test_migrate_from_v1() {
        let bob_key = hex::encode([2u8; 32]);
        let charlie_key = hex::encode([3u8; 32]);
        let creator_bytes: Vec<u8> = vec![1u8; 32];
        let v1_json = serde_json::json!({
            "members": [bob_key.clone(), charlie_key],
            "display_names": { bob_key.clone(): "Bob" },
            "membership_revision": 5,
            "name": "Old",
            "description": "",
            "creator": creator_bytes,
            "created_at": 1000,
            "mls_group_id": "aa".repeat(16),
            "metadata_topic": "x0x.group.aa.meta",
            "chat_topic_prefix": "x0x.group.aa.chat",
        });
        let mut info: GroupInfo = serde_json::from_value(v1_json).unwrap();
        assert!(info.members_v2.is_empty());
        info.migrate_from_v1();
        assert_eq!(info.members_v2.len(), 3);
        let creator_hex = hex::encode([1u8; 32]);
        let bob_hex = hex::encode([2u8; 32]);
        assert_eq!(info.members_v2[&creator_hex].role, GroupRole::Admin);
        assert_eq!(info.members_v2[&bob_hex].role, GroupRole::Member);
        assert_eq!(
            info.members_v2[&bob_hex].display_name.as_deref(),
            Some("Bob")
        );
        assert_eq!(info.roster_revision, 5);

        let count = info.members_v2.len();
        info.migrate_from_v1();
        assert_eq!(info.members_v2.len(), count);
    }

    #[test]
    fn legacy_group_without_plane_field_grandfathers_to_gss() {
        let json = serde_json::json!({
            "name": "Old",
            "description": "",
            "creator": vec![1u8; 32],
            "created_at": 1000,
            "mls_group_id": "aa".repeat(16),
            "metadata_topic": "x0x.group.aa.meta",
            "chat_topic_prefix": "x0x.group.aa.chat",
            "shared_secret": vec![7u8; 32],
            "secret_epoch": 3,
        });
        let info: GroupInfo = serde_json::from_value(json).expect("deserialize legacy blob");
        assert_eq!(
            info.secure_plane,
            SecureGroupPlane::Gss,
            "a group blob without secure_plane must grandfather to GSS"
        );
    }

    #[test]
    fn with_policy_constructor_stays_on_gss_plane() {
        let info = GroupInfo::new("T".into(), "".into(), agent(1), "aa".repeat(16));
        assert_eq!(info.secure_plane, SecureGroupPlane::Gss);
    }

    #[test]
    fn secure_plane_survives_json_roundtrip() {
        let mut info = GroupInfo::new("T".into(), "".into(), agent(1), "aa".repeat(16));
        info.secure_plane = SecureGroupPlane::TreeKem;
        let json = serde_json::to_string(&info).expect("serialize");
        let restored: GroupInfo = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(restored.secure_plane, SecureGroupPlane::TreeKem);
    }

    #[test]
    fn test_to_group_card_hidden_returns_none() {
        let info = GroupInfo::new("T".into(), "".into(), agent(1), "aa".repeat(16));
        assert!(info.to_group_card().is_none());
    }

    #[test]
    fn test_to_group_card_public() {
        let info = GroupInfo::with_policy(
            "T".into(),
            "d".into(),
            agent(1),
            "aa".repeat(16),
            GroupPolicyPreset::PublicRequestSecure.to_policy(),
        );
        let card = info.to_group_card().unwrap();
        assert_eq!(card.name, "T");
        assert_eq!(card.member_count, 1);
        assert!(card.request_access_enabled);
    }

    #[test]
    fn test_caller_role() {
        let info = GroupInfo::new("T".into(), "".into(), agent(1), "aa".repeat(16));
        let creator_hex = hex::encode([1u8; 32]);
        assert_eq!(info.caller_role(&creator_hex), Some(GroupRole::Admin));
        let stranger_hex = hex::encode([9u8; 32]);
        assert_eq!(info.caller_role(&stranger_hex), None);
    }

    #[test]
    fn default_invite_max_role_is_member() {
        assert_eq!(default_invite_max_role(), GroupRole::Member);
    }

    fn certified_fixture() -> (
        crate::identity::UserKeypair,
        crate::identity::AgentKeypair,
        crate::identity::AgentCertificate,
    ) {
        let user = crate::identity::UserKeypair::generate().expect("user keypair");
        let agent = crate::identity::AgentKeypair::generate().expect("agent keypair");
        let cert = crate::identity::AgentCertificate::issue(&user, &agent).expect("cert issue");
        (user, agent, cert)
    }

    #[test]
    fn set_member_certificate_rejects_digest_mismatch_and_sets_both_on_match() {
        let (user, agent_kp, cert) = certified_fixture();
        let other_agent = crate::identity::AgentKeypair::generate().unwrap();
        let other_cert =
            crate::identity::AgentCertificate::issue(&user, &other_agent).expect("other cert");
        let agent_hex = hex::encode(agent_kp.agent_id().as_bytes());
        let committed = owner_cert::certificate_digest_hex(&cert);

        let mut info = GroupInfo::new("T".into(), String::new(), agent(1), "aabb".repeat(8));
        info.add_member(agent_hex.clone(), GroupRole::Member, None, None);
        info.members_v2
            .get_mut(&agent_hex)
            .unwrap()
            .certificate_digest = Some(committed.clone());

        let err = info
            .set_member_certificate(&agent_hex, other_cert)
            .expect_err("mismatching digest must be refused");
        assert_eq!(err, SetMemberCertificateError::CertificateDigestMismatch);
        let m = info.members_v2.get(&agent_hex).unwrap();
        assert!(
            m.certificate.is_none(),
            "refused install must not touch the entry"
        );
        assert_eq!(m.certificate_digest.as_deref(), Some(committed.as_str()));

        info.set_member_certificate(&agent_hex, cert.clone())
            .expect("matching digest installs");
        let m = info.members_v2.get(&agent_hex).unwrap();
        assert!(m.certificate.as_ref().is_some_and(|c| *c == cert));
        assert_eq!(m.certificate_digest.as_deref(), Some(committed.as_str()));

        info.set_member_certificate(&"ff".repeat(32), {
            let (u, a) = (
                crate::identity::UserKeypair::generate().unwrap(),
                crate::identity::AgentKeypair::generate().unwrap(),
            );
            crate::identity::AgentCertificate::issue(&u, &a).unwrap()
        })
        .expect("absent member is a no-op success");
    }

    #[test]
    fn owner_cert_verdict_digest_pending_never_graced_nor_evicted() {
        let (user, _agent_kp, cert) = certified_fixture();
        let mut policy = GroupPolicyPreset::PublicRequestSecure.to_policy();
        policy.admission = GroupAdmission::OwnerCertified(user.user_id());
        let mut info = GroupInfo::with_policy(
            "T".into(),
            String::new(),
            agent(1),
            "aabb".repeat(8),
            policy,
        );
        let creator_hex = hex::encode([1u8; 32]);
        {
            let m = info.members_v2.get_mut(&creator_hex).unwrap();
            m.certificate_digest = Some(owner_cert::certificate_digest_hex(&cert));
            m.certificate_missing_since_ms = Some(1);
        }

        let evidence = owner_cert::OwnerCertEvidence::new(10_000_000);
        let verdict = info.owner_cert_verdict(&evidence);
        assert_eq!(
            verdict.per_member.get(&creator_hex),
            Some(&owner_cert::MemberCertStatus::DigestPending),
            "digest-only seat must be reported pending"
        );
        assert!(verdict.in_grace().is_empty());
        assert!(verdict.failed().is_empty());
        assert_eq!(verdict.digest_pending(), vec![creator_hex.clone()]);
        assert!(!verdict.is_all_clean());
        assert_eq!(
            info.members_v2[&creator_hex].certificate_missing_since_ms,
            None
        );

        let plain_hex = hex::encode([7u8; 32]);
        info.add_member(plain_hex.clone(), GroupRole::Member, None, None);
        let verdict2 = info.owner_cert_verdict(&evidence);
        assert!(matches!(
            verdict2.per_member.get(&plain_hex),
            Some(owner_cert::MemberCertStatus::InGrace { .. })
        ));
        assert_eq!(verdict2.digest_pending(), vec![creator_hex]);
    }

    #[test]
    fn creator_seat_expired_certificate_never_becomes_eviction_eligible() {
        let (user, creator_kp, _cert) = certified_fixture();
        let creator_hex = hex::encode(creator_kp.agent_id().as_bytes());
        let expired_creator =
            crate::identity::AgentCertificate::issue_with_expiry(&user, &creator_kp, Some(1))
                .expect("expired creator cert");
        let member_kp = crate::identity::AgentKeypair::generate().unwrap();
        let member_hex = hex::encode(member_kp.agent_id().as_bytes());
        let expired_member =
            crate::identity::AgentCertificate::issue_with_expiry(&user, &member_kp, Some(1))
                .expect("expired member cert");

        let mut source = GroupInfo::new(
            "S".into(),
            String::new(),
            creator_kp.agent_id(),
            "aabb".repeat(8),
        );
        source
            .set_member_certificate(&creator_hex, expired_creator.clone())
            .expect("the source seat binds its certificate");
        source.add_member(member_hex.clone(), GroupRole::Member, None, None);
        source
            .set_member_certificate(&member_hex, expired_member.clone())
            .expect("the source seat binds its certificate");
        let projection = state_commit::roster_projection(&source.members_v2);
        assert!(
            projection
                .get(&creator_hex)
                .and_then(|snap| snap.certificate.as_ref())
                .is_some_and(|cert| *cert == expired_creator)
                && projection
                    .get(&member_hex)
                    .and_then(|snap| snap.certificate.as_ref())
                    .is_some_and(|cert| *cert == expired_member),
            "the carried snapshots hold the expired bytes"
        );

        let mut policy = GroupPolicyPreset::PublicRequestSecure.to_policy();
        policy.admission = GroupAdmission::OwnerCertified(user.user_id());
        let mut info = GroupInfo::with_policy(
            "T".into(),
            String::new(),
            creator_kp.agent_id(),
            "aabb".repeat(8),
            policy.clone(),
        );
        info.members_v2
            .get_mut(&creator_hex)
            .unwrap()
            .certificate_digest = Some(owner_cert::certificate_digest_hex(&expired_creator));
        info.add_member(member_hex.clone(), GroupRole::Member, None, None);
        info.members_v2
            .get_mut(&member_hex)
            .unwrap()
            .certificate_digest = Some(owner_cert::certificate_digest_hex(&expired_member));
        info.apply_reconstructed_roster(&projection);
        assert!(
            info.members_v2[&creator_hex].certificate.is_some()
                && info.members_v2[&member_hex].certificate.is_some(),
            "the chain-carried expired bytes install digest-anchored"
        );

        let evidence = owner_cert::OwnerCertEvidence::new(10_000_000);
        let verdict = info.owner_cert_verdict(&evidence);
        assert_eq!(
            verdict.per_member.get(&creator_hex),
            Some(&owner_cert::MemberCertStatus::DigestPending),
            "the creator's own expired certificate holds the seat pending"
        );
        assert!(
            verdict.failed().iter().all(|(hex, _)| hex != &creator_hex),
            "the creator seat never enters the eviction set"
        );
        assert_eq!(
            verdict.per_member.get(&member_hex),
            Some(&owner_cert::MemberCertStatus::Failed {
                reason: owner_cert::OwnerCertFailure::Expired
            }),
            "an ordinary member's expired certificate stays the eviction set"
        );
        assert!(
            !verdict.is_all_clean(),
            "an expired creator certificate still fails clean-required operations closed"
        );

        let failures = info.enforce_owner_certified_admission("authority", &verdict);
        assert!(
            failures.iter().all(|(hex, _)| hex != &creator_hex),
            "no enforced removal may name the creator"
        );
        assert!(
            info.members_v2.contains_key(&creator_hex),
            "the creator stays seated"
        );
        assert_eq!(
            info.members_v2.get(&member_hex).map(|seat| seat.state),
            Some(GroupMemberState::Removed),
            "the ordinary member is removed"
        );

        let other_user = crate::identity::UserKeypair::generate().unwrap();
        let wrong_owner =
            crate::identity::AgentCertificate::issue(&other_user, &creator_kp).unwrap();
        let mut strict = GroupInfo::with_policy(
            "T".into(),
            String::new(),
            creator_kp.agent_id(),
            "aabb".repeat(8),
            policy,
        );
        strict
            .set_member_certificate(&creator_hex, wrong_owner)
            .expect("seat binds the bytes; verification happens at the verdict");
        let strict_verdict = strict.owner_cert_verdict(&evidence);
        assert!(
            matches!(
                strict_verdict.per_member.get(&creator_hex),
                Some(owner_cert::MemberCertStatus::Failed { .. })
            ),
            "a non-expiry creator failure is not held"
        );

        let mut announced_expired = owner_cert::OwnerCertEvidence::new(10_000_000);
        announced_expired.insert_cert(creator_hex.clone(), expired_creator.clone());
        let announced_verdict = strict.owner_cert_verdict(&announced_expired);
        assert!(
            matches!(
                announced_verdict.per_member.get(&creator_hex),
                Some(owner_cert::MemberCertStatus::Failed { .. })
            ),
            "an expired ANNOUNCED certificate does not hold a creator whose committed one fails otherwise"
        );

        let mut unfetchable = owner_cert::OwnerCertEvidence::new(10_000_000);
        unfetchable.observe_pending_digest(creator_hex.clone(), [9; 32]);
        info.members_v2
            .get_mut(&creator_hex)
            .unwrap()
            .certificate_missing_since_ms = Some(1);
        let grace_verdict = info.owner_cert_verdict(&unfetchable);
        assert_eq!(
            grace_verdict.per_member.get(&creator_hex),
            Some(&owner_cert::MemberCertStatus::DigestPending),
            "past the grace window the creator's own expired certificate still holds"
        );
    }

    #[test]
    fn apply_reconstructed_roster_copies_certificate_digest_across_gap() {
        let (_user, agent_kp, cert) = certified_fixture();
        let agent_hex = hex::encode(agent_kp.agent_id().as_bytes());
        let committed = owner_cert::certificate_digest_hex(&cert);

        let mut source = GroupInfo::new("S".into(), String::new(), agent(1), "aabb".repeat(8));
        let creator_hex = hex::encode([1u8; 32]);
        source
            .set_member_certificate(&creator_hex, cert.clone())
            .expect("creator cert installs");
        source.add_member(agent_hex.clone(), GroupRole::Member, None, None);
        source
            .members_v2
            .get_mut(&agent_hex)
            .unwrap()
            .certificate_digest = Some(committed.clone());

        let projection = state_commit::roster_projection(&source.members_v2);
        let signed_root = state_commit::roster_root_of_projection(&projection);

        let mut adopted = GroupInfo::new("S".into(), String::new(), agent(9), "aabb".repeat(8));
        adopted.apply_reconstructed_roster(&projection);

        assert_eq!(
            state_commit::compute_roster_root(&adopted.members_v2),
            signed_root,
            "materialized roster must re-derive the projection's signed root"
        );
        let creator = adopted.members_v2.get(&creator_hex).unwrap();
        assert_eq!(
            creator.certificate.as_ref(),
            Some(&cert),
            "a byte-bearing source seat materializes with its bytes (#1023)"
        );
        assert_eq!(
            creator.certificate_digest.as_deref(),
            Some(committed.as_str())
        );
        let digest_only = adopted.members_v2.get(&agent_hex).unwrap();
        assert!(
            digest_only.certificate.is_none(),
            "a digest-only source seat materializes with no bytes, only the digest"
        );
        assert_eq!(
            digest_only.certificate_digest.as_deref(),
            Some(committed.as_str())
        );
    }

    #[test]
    fn apply_reconstructed_roster_mismatched_local_cert_keeps_committed_digest() {
        let (_user, agent_kp, cert) = certified_fixture();
        let agent_hex = hex::encode(agent_kp.agent_id().as_bytes());
        let committed = owner_cert::certificate_digest_hex(&cert);

        let mut source = GroupInfo::new("S".into(), String::new(), agent(1), "aabb".repeat(8));
        source.add_member(agent_hex.clone(), GroupRole::Member, None, None);
        source
            .members_v2
            .get_mut(&agent_hex)
            .unwrap()
            .certificate_digest = Some(committed.clone());
        let projection = state_commit::roster_projection(&source.members_v2);
        let signed_root = state_commit::roster_root_of_projection(&projection);

        let (_user2, _agent2_kp, other_cert) = certified_fixture();
        let mut adopted = GroupInfo::new("S".into(), String::new(), agent(9), "aabb".repeat(8));
        adopted.add_member(agent_hex.clone(), GroupRole::Member, None, None);
        adopted
            .set_member_certificate(&agent_hex, other_cert)
            .expect("local bytes install before the fold");
        assert!(adopted.members_v2[&agent_hex].certificate.is_some());

        adopted.apply_reconstructed_roster(&projection);

        let m = adopted.members_v2.get(&agent_hex).unwrap();
        assert!(
            m.certificate.is_none(),
            "mismatching local bytes must be dropped"
        );
        assert_eq!(
            m.certificate_digest.as_deref(),
            Some(committed.as_str()),
            "committed digest must be kept"
        );
        assert_eq!(
            state_commit::compute_roster_root(&adopted.members_v2),
            signed_root
        );
    }

    #[test]
    fn apply_reconstructed_roster_seats_snapshot_bytes_after_digest_check() {
        let (_user, _agent_kp, cert) = certified_fixture();
        let committed = owner_cert::certificate_digest_hex(&cert);

        let mut source = GroupInfo::new("S".into(), String::new(), agent(1), "aabb".repeat(8));
        let creator_hex = hex::encode([1u8; 32]);
        source
            .set_member_certificate(&creator_hex, cert.clone())
            .expect("creator cert installs");
        let projection = state_commit::roster_projection(&source.members_v2);
        assert!(
            projection
                .get(&creator_hex)
                .is_some_and(|snap| snap.certificate.is_some()),
            "post-#1023 capture carries the seat bytes"
        );
        let signed_root = state_commit::roster_root_of_projection(&projection);

        let mut digest_only = GroupInfo::new("S".into(), String::new(), agent(8), "aabb".repeat(8));
        digest_only.add_member(creator_hex.clone(), GroupRole::Member, None, None);
        digest_only
            .members_v2
            .get_mut(&creator_hex)
            .unwrap()
            .certificate_digest = Some(committed.clone());
        digest_only.apply_reconstructed_roster(&projection);
        assert_eq!(
            digest_only.members_v2[&creator_hex].certificate.as_ref(),
            Some(&cert),
            "matched snapshot bytes install on a digest-only seat"
        );
        assert_eq!(
            state_commit::compute_roster_root(&digest_only.members_v2),
            signed_root
        );

        let (_user2, _agent2_kp, other_cert) = certified_fixture();
        let mut mismatched = projection.clone();
        mismatched.get_mut(&creator_hex).unwrap().certificate = Some(other_cert);
        let mut strict = GroupInfo::new("S".into(), String::new(), agent(7), "aabb".repeat(8));
        strict.add_member(creator_hex.clone(), GroupRole::Member, None, None);
        strict
            .members_v2
            .get_mut(&creator_hex)
            .unwrap()
            .certificate_digest = Some(committed.clone());
        strict.apply_reconstructed_roster(&mismatched);
        assert!(
            strict.members_v2[&creator_hex].certificate.is_none(),
            "snapshot bytes for another admission must not install"
        );
        assert_eq!(
            strict.members_v2[&creator_hex]
                .certificate_digest
                .as_deref(),
            Some(committed.as_str())
        );
        assert_eq!(
            state_commit::compute_roster_root(&strict.members_v2),
            state_commit::roster_root_of_projection(&mismatched)
        );
    }

    #[test]
    fn groupinfo_json_round_trips_byte_bearing_retained_commit() {
        let (_user, agent_kp, cert) = certified_fixture();
        let creator_hex = hex::encode([1u8; 32]);
        let mut info = GroupInfo::new("S".into(), String::new(), agent(1), "aabb".repeat(8));
        info.set_member_certificate(&creator_hex, cert.clone())
            .expect("creator cert installs");
        let commit = state_commit::GroupStateCommit::sign(
            "aabb".repeat(8),
            1,
            None,
            state_commit::compute_roster_root(&info.members_v2),
            "ph".to_string(),
            "mh".to_string(),
            None,
            false,
            0,
            &agent_kp,
        )
        .expect("fixture commit signs");
        info.retain_commit(&commit);
        let json = serde_json::to_string(&info).expect("GroupInfo encodes");
        let back: GroupInfo = serde_json::from_str(&json).expect("GroupInfo decodes");
        assert_eq!(
            back.commit_log[0].roster[&creator_hex].certificate.as_ref(),
            Some(&cert),
            "the retained snapshot certificate survives the store round-trip"
        );
    }

    #[test]
    fn retain_commit_ages_certificate_carry_to_newest_links() {
        let (_user, agent_kp, cert) = certified_fixture();
        let creator_hex = hex::encode([1u8; 32]);
        let mut info = GroupInfo::new("S".into(), String::new(), agent(1), "aabb".repeat(8));
        info.set_member_certificate(&creator_hex, cert.clone())
            .expect("creator cert installs");
        let total = state_commit::RETAINED_CERT_CARRY_LINKS + 2;
        for revision in 1..=total as u64 {
            let commit = state_commit::GroupStateCommit::sign(
                "aabb".repeat(8),
                revision,
                None,
                state_commit::compute_roster_root(&info.members_v2),
                "ph".to_string(),
                "mh".to_string(),
                None,
                false,
                0,
                &agent_kp,
            )
            .expect("fixture commit signs");
            info.retain_commit(&commit);
        }
        assert_eq!(info.commit_log.len(), total);
        let carry = state_commit::RETAINED_CERT_CARRY_LINKS;
        let aged_out = total - carry;
        for (index, retained) in info.commit_log.iter().enumerate() {
            let snapshot = retained.roster[&creator_hex].certificate.as_ref();
            if index < aged_out {
                assert!(
                    snapshot.is_none(),
                    "link {index} older than the carry window must age to digest-only"
                );
            } else {
                assert!(
                    snapshot.is_some_and(|seated| seated == &cert),
                    "link {index} inside the carry window keeps the bytes"
                );
            }
        }
    }

    #[test]
    fn hydrate_member_certificates_falls_back_to_commit_log_snapshots() {
        let (_user, agent_kp, cert) = certified_fixture();
        let agent_hex = hex::encode(agent_kp.agent_id().as_bytes());
        let committed = owner_cert::certificate_digest_hex(&cert);

        let mut authority = GroupInfo::new("S".into(), String::new(), agent(1), "aabb".repeat(8));
        authority.add_member(agent_hex.clone(), GroupRole::Member, None, None);
        authority
            .set_member_certificate(&agent_hex, cert.clone())
            .expect("cert installs");
        let commit = state_commit::GroupStateCommit::sign(
            "aabb".repeat(8),
            1,
            None,
            state_commit::compute_roster_root(&authority.members_v2),
            "ph".to_string(),
            "mh".to_string(),
            None,
            false,
            0,
            &agent_kp,
        )
        .expect("fixture commit signs");
        let retained = state_commit::RetainedCommit {
            commit,
            roster: state_commit::roster_projection(&authority.members_v2),
            meta: Some(state_commit::GroupPublicMeta::default()),
        };

        let mut holder = GroupInfo::new("S".into(), String::new(), agent(2), "aabb".repeat(8));
        holder.add_member(agent_hex.clone(), GroupRole::Member, None, None);
        holder
            .members_v2
            .get_mut(&agent_hex)
            .unwrap()
            .certificate_digest = Some(committed.clone());
        holder.commit_log.push(retained.clone());
        assert_eq!(
            holder.hydrate_member_certificates(&[]),
            1,
            "the retained snapshot must hydrate the digest-only seat"
        );
        assert_eq!(
            holder.members_v2[&agent_hex].certificate.as_ref(),
            Some(&cert)
        );
        assert_eq!(
            holder.members_v2[&agent_hex].certificate_digest.as_deref(),
            Some(committed.as_str())
        );

        let (_user3, _agent3_kp, cert3) = certified_fixture();
        let re_keyed = owner_cert::certificate_digest_hex(&cert3);
        let mut stale_holder =
            GroupInfo::new("S".into(), String::new(), agent(3), "aabb".repeat(8));
        stale_holder.add_member(agent_hex.clone(), GroupRole::Member, None, None);
        stale_holder
            .members_v2
            .get_mut(&agent_hex)
            .unwrap()
            .certificate_digest = Some(re_keyed);
        stale_holder.commit_log.push(retained);
        assert_eq!(
            stale_holder.hydrate_member_certificates(&[]),
            0,
            "snapshot bytes for a different admission must not hydrate"
        );
        assert!(stale_holder.members_v2[&agent_hex].certificate.is_none());
    }

    #[test]
    fn hydrate_member_certificates_installs_only_digest_matching_bytes() {
        let (_user, agent_kp, cert) = certified_fixture();
        let (_user2, agent2_kp, other_cert) = certified_fixture();
        let agent_hex = hex::encode(agent_kp.agent_id().as_bytes());
        let other_hex = hex::encode(agent2_kp.agent_id().as_bytes());
        let committed = owner_cert::certificate_digest_hex(&cert);
        let other_committed = owner_cert::certificate_digest_hex(&other_cert);

        let mut info = GroupInfo::new("T".into(), String::new(), agent(1), "aabb".repeat(8));
        for (hex, digest) in [
            (agent_hex.clone(), committed.clone()),
            (other_hex.clone(), other_committed.clone()),
        ] {
            info.add_member(hex.clone(), GroupRole::Member, None, None);
            info.members_v2.get_mut(&hex).unwrap().certificate_digest = Some(digest);
        }

        let hydrated = info.hydrate_member_certificates(&[
            (agent_hex.clone(), other_cert.clone()),
            (other_hex.clone(), other_cert.clone()),
        ]);
        assert_eq!(hydrated, 1, "only the digest-matching install counts");
        assert!(
            info.members_v2[&agent_hex].certificate.is_none(),
            "mismatch is ignored; the seat stays digest-only"
        );
        assert_eq!(
            info.members_v2[&agent_hex].certificate_digest.as_deref(),
            Some(committed.as_str())
        );
        let seated = info.members_v2.get(&other_hex).unwrap();
        assert!(seated
            .certificate
            .as_ref()
            .is_some_and(|c| *c == other_cert));
        assert_eq!(
            seated.certificate_digest.as_deref(),
            Some(other_committed.as_str())
        );

        assert_eq!(
            info.hydrate_member_certificates(&[(agent_hex.clone(), cert.clone())]),
            1
        );
        assert!(info.members_v2[&agent_hex]
            .certificate
            .as_ref()
            .is_some_and(|c| *c == cert));
        assert_eq!(
            info.hydrate_member_certificates(&[(agent_hex.clone(), cert)]),
            0
        );
    }

    #[test]
    fn repair_member_certificate_digests_adopts_bytes_digest_on_mismatch() {
        let (_user, agent_kp, cert) = certified_fixture();
        let agent_hex = hex::encode(agent_kp.agent_id().as_bytes());
        let real = owner_cert::certificate_digest_hex(&cert);

        let mut info = GroupInfo::new("T".into(), String::new(), agent(1), "aabb".repeat(8));
        info.add_member(agent_hex.clone(), GroupRole::Member, None, None);
        {
            let m = info.members_v2.get_mut(&agent_hex).unwrap();
            m.certificate = Some(cert.clone());
            m.certificate_digest = Some("00".repeat(32));
        }
        let (_u3, _a3, legacy_cert) = certified_fixture();
        let legacy_hex = hex::encode([2u8; 32]);
        info.add_member(legacy_hex.clone(), GroupRole::Member, None, None);
        info.members_v2.get_mut(&legacy_hex).unwrap().certificate = Some(legacy_cert);
        let digest_only_hex = hex::encode([3u8; 32]);
        let orphan_digest = "11".repeat(32);
        info.add_member(digest_only_hex.clone(), GroupRole::Member, None, None);
        info.members_v2
            .get_mut(&digest_only_hex)
            .unwrap()
            .certificate_digest = Some(orphan_digest.clone());

        assert_eq!(info.repair_member_certificate_digests(), 1);
        let m = info.members_v2.get(&agent_hex).unwrap();
        assert!(
            m.certificate.as_ref().is_some_and(|c| *c == cert),
            "repair never touches the bytes"
        );
        assert_eq!(m.certificate_digest.as_deref(), Some(real.as_str()));
        assert!(
            info.members_v2[&legacy_hex].certificate_digest.is_none(),
            "legacy no-digest entry must not be backfilled"
        );
        assert_eq!(
            info.members_v2[&digest_only_hex]
                .certificate_digest
                .as_deref(),
            Some(orphan_digest.as_str()),
            "digest-only entry is left alone"
        );
        assert_eq!(info.repair_member_certificate_digests(), 0);
    }

    struct CommittedHome {
        owner: crate::identity::UserKeypair,
        creator_kp: crate::identity::AgentKeypair,
        creator_hex: String,
        info: GroupInfo,
        now_unix: u64,
    }

    fn committed_home() -> CommittedHome {
        let (owner, creator_kp, cert) = certified_fixture();
        let creator_hex = hex::encode(creator_kp.agent_id().as_bytes());
        let mut info = GroupInfo::with_policy(
            "Home".into(),
            String::new(),
            creator_kp.agent_id(),
            "ab".repeat(32),
            GroupPolicy::home(&owner.user_id()),
        );
        info.set_member_certificate(&creator_hex, cert.clone())
            .expect("the creator's certificate binds its seat");
        info.home = Some(HomeMetadata {
            primary_agent: creator_hex.clone(),
            placements: BTreeMap::new(),
            provisioned_at_ms: 1,
        });
        assert!(!info.is_home_scope(), "nothing committed yet");
        let now_unix = owner_cert::restore_clock_now();
        let mut evidence = owner_cert::OwnerCertEvidence::new(now_unix);
        evidence.insert_cert(creator_hex.clone(), cert);
        let verdict = info.owner_cert_verdict(&evidence);
        assert!(verdict.is_all_clean());
        info.seal_commit_with_owner_certs(&creator_kp, 1_000, &verdict)
            .expect("the creator seals the Home metadata");
        assert!(info.is_home_scope(), "fixture: a committed Home scope");
        CommittedHome {
            owner,
            creator_kp,
            creator_hex,
            info,
            now_unix,
        }
    }

    fn unbound_anonymous_evidence(home: &CommittedHome) -> owner_cert::OwnerCertEvidence {
        let mut evidence = owner_cert::OwnerCertEvidence::new(home.now_unix);
        evidence.observe_pending_digest(
            home.creator_hex.clone(),
            crate::announce_v3::anonymous_cert_digest(),
        );
        evidence
    }

    fn anonymous_evidence(home: &CommittedHome) -> owner_cert::OwnerCertEvidence {
        let mut evidence = unbound_anonymous_evidence(home);
        evidence.observe_bound_machine_anonymous(home.creator_hex.clone());
        assert!(evidence.anonymous_from_bound_machine(&home.creator_hex));
        evidence
    }

    fn creator_status(
        info: &mut GroupInfo,
        creator_hex: &str,
        evidence: &owner_cert::OwnerCertEvidence,
    ) -> owner_cert::MemberCertStatus {
        let pure_fails = info
            .owner_cert_admission_failures(evidence)
            .iter()
            .any(|(agent_hex, _)| agent_hex == creator_hex);
        let status = info
            .owner_cert_verdict(evidence)
            .per_member
            .get(creator_hex)
            .cloned()
            .expect("the creator is an active member");
        assert_eq!(
            pure_fails,
            status != owner_cert::MemberCertStatus::Clean,
            "the pure check disagrees with the verdict {status:?}"
        );
        status
    }

    fn missing_since(info: &GroupInfo, agent_hex: &str) -> Option<u64> {
        info.members_v2[agent_hex].certificate_missing_since_ms
    }

    fn seat_bytes(info: &mut GroupInfo, agent_hex: &str, cert: crate::identity::AgentCertificate) {
        let seat = info.members_v2.get_mut(agent_hex).expect("seat");
        seat.certificate_digest = Some(owner_cert::certificate_digest_hex(&cert));
        seat.certificate = Some(cert);
    }

    #[test]
    fn home_anonymous_digest_is_no_disclosure_for_a_valid_embedded_certificate() {
        // ADR 0108 §4: an owner device that never consented announces
        // anonymously; in a committed Home that is absence of disclosure,
        // not a contradiction of the committed certificate.
        let mut home = committed_home();
        let evidence = anonymous_evidence(&home);
        let creator = home.creator_hex.clone();

        assert_eq!(evidence.disclosed_digest_for(&creator, true), None);
        assert!(!evidence.disclosed_fetch_in_flight(&creator, true));
        assert_eq!(
            evidence.disclosed_digest_for(&creator, false),
            Some(crate::announce_v3::anonymous_cert_digest()),
            "outside Home scope the digest reads as today"
        );
        assert!(evidence.disclosed_fetch_in_flight(&creator, false));

        home.info
            .members_v2
            .get_mut(&creator)
            .expect("creator seat")
            .certificate_missing_since_ms = Some(5);
        assert_eq!(
            creator_status(&mut home.info, &creator, &evidence),
            owner_cert::MemberCertStatus::Clean
        );
        assert_eq!(missing_since(&home.info, &creator), None);
        assert_eq!(
            creator_status(&mut home.info, &creator, &evidence),
            owner_cert::MemberCertStatus::Clean
        );
        assert_eq!(missing_since(&home.info, &creator), None);
        assert!(home.info.owner_cert_verdict(&evidence).is_all_clean());
    }

    #[test]
    fn ordinary_owner_certified_group_keeps_todays_anonymous_rule() {
        let (owner, creator_kp, cert) = certified_fixture();
        let creator_hex = hex::encode(creator_kp.agent_id().as_bytes());
        let mut policy = GroupPolicyPreset::PublicRequestSecure.to_policy();
        policy.admission = GroupAdmission::OwnerCertified(owner.user_id());
        let mut info = GroupInfo::with_policy(
            "T".into(),
            String::new(),
            creator_kp.agent_id(),
            "cd".repeat(32),
            policy,
        );
        info.set_member_certificate(&creator_hex, cert.clone())
            .expect("the creator's certificate binds its seat");
        let now_unix = owner_cert::restore_clock_now();
        let mut clean = owner_cert::OwnerCertEvidence::new(now_unix);
        clean.insert_cert(creator_hex.clone(), cert);
        let verdict = info.owner_cert_verdict(&clean);
        info.seal_commit_with_owner_certs(&creator_kp, 1_000, &verdict)
            .expect("seal");
        assert!(!info.is_home_scope());

        let mut evidence = owner_cert::OwnerCertEvidence::new(now_unix);
        evidence.observe_pending_digest(
            creator_hex.clone(),
            crate::announce_v3::anonymous_cert_digest(),
        );
        evidence.observe_bound_machine_anonymous(creator_hex.clone());
        assert!(matches!(
            creator_status(&mut info, &creator_hex, &evidence),
            owner_cert::MemberCertStatus::InGrace { .. }
        ));
        assert!(missing_since(&info, &creator_hex).is_some());
    }

    #[test]
    fn home_anonymous_digest_from_another_machine_keeps_todays_rule() {
        let mut home = committed_home();
        let creator = home.creator_hex.clone();
        let evidence = unbound_anonymous_evidence(&home);
        assert!(!evidence.anonymous_from_bound_machine(&creator));
        assert_eq!(
            evidence.disclosed_digest_for(&creator, true),
            Some(crate::announce_v3::anonymous_cert_digest())
        );
        assert!(evidence.disclosed_fetch_in_flight(&creator, true));
        assert!(matches!(
            creator_status(&mut home.info, &creator, &evidence),
            owner_cert::MemberCertStatus::InGrace { .. }
        ));
        assert!(missing_since(&home.info, &creator).is_some());

        let mut info = home.info.clone();
        seat_bytes(
            &mut info,
            &creator,
            crate::identity::AgentCertificate::issue_with_expiry(
                &home.owner,
                &home.creator_kp,
                Some(1),
            )
            .expect("expired cert"),
        );
        assert!(info.is_home_scope());
        assert!(matches!(
            creator_status(&mut info, &creator, &evidence),
            owner_cert::MemberCertStatus::InGrace { .. }
        ));
    }

    #[test]
    fn bound_machine_mark_follows_the_recorded_digest() {
        let home = committed_home();
        let creator = home.creator_hex.clone();
        let anonymous = crate::announce_v3::anonymous_cert_digest();
        let mut evidence = owner_cert::OwnerCertEvidence::new(home.now_unix);
        evidence.observe_bound_machine_anonymous(creator.clone());
        assert!(
            !evidence.anonymous_from_bound_machine(&creator),
            "no digest"
        );

        evidence.observe_pending_digest(creator.clone(), anonymous);
        evidence.observe_bound_machine_anonymous(creator.clone());
        assert!(evidence.anonymous_from_bound_machine(&creator));
        assert_eq!(evidence.disclosed_digest_for(&creator, true), None);

        evidence.observe_pending_digest(creator.clone(), [0xEE; 32]);
        evidence.observe_pending_digest(creator.clone(), anonymous);
        assert!(
            !evidence.anonymous_from_bound_machine(&creator),
            "a re-recorded digest needs its own mark"
        );
        assert_eq!(
            evidence.disclosed_digest_for(&creator, true),
            Some(anonymous)
        );

        evidence.observe_bound_machine_anonymous(creator.clone());
        let cert =
            crate::identity::AgentCertificate::issue(&home.owner, &home.creator_kp).expect("cert");
        evidence.insert_cert(creator.clone(), cert);
        assert!(!evidence.anonymous_from_bound_machine(&creator));
    }

    #[test]
    fn home_certificate_bearing_digest_still_stales_the_embedded_certificate() {
        let mut home = committed_home();
        let creator = home.creator_hex.clone();
        let rotated = crate::identity::AgentCertificate::issue_with_expiry(
            &home.owner,
            &home.creator_kp,
            Some(home.now_unix + 86_400),
        )
        .expect("rotated cert");
        let mut evidence = owner_cert::OwnerCertEvidence::new(home.now_unix);
        evidence.observe_pending_digest(
            creator.clone(),
            crate::announce_v3::cert_digest(&Some(home.owner.user_id()), &Some(rotated)),
        );
        assert!(evidence.disclosed_fetch_in_flight(&creator, true));
        assert!(matches!(
            creator_status(&mut home.info, &creator, &evidence),
            owner_cert::MemberCertStatus::InGrace { .. }
        ));
        assert!(missing_since(&home.info, &creator).is_some());
    }

    #[test]
    fn home_anonymous_digest_never_cleans_invalid_embedded_evidence() {
        let base = committed_home();
        let creator = base.creator_hex.clone();
        let stranger = crate::identity::UserKeypair::generate().expect("stranger");
        let other_agent = crate::identity::AgentKeypair::generate().expect("other agent");
        let tampered = {
            let cert = crate::identity::AgentCertificate::issue(&base.owner, &base.creator_kp)
                .expect("cert");
            let mut value = serde_json::to_value(&cert).expect("cert json");
            let first = value["signature"][0].as_u64().expect("signature byte");
            value["signature"][0] = serde_json::json!((first + 1) % 256);
            serde_json::from_value::<crate::identity::AgentCertificate>(value)
                .expect("tampered cert decodes")
        };
        enum Expect {
            Failed,
            Held,
        }
        let cases: Vec<(
            &str,
            Option<crate::identity::AgentCertificate>,
            bool,
            Expect,
        )> = vec![
            ("invalid_signature", Some(tampered), false, Expect::Failed),
            (
                "wrong_owner",
                Some(
                    crate::identity::AgentCertificate::issue(&stranger, &base.creator_kp)
                        .expect("cert"),
                ),
                false,
                Expect::Failed,
            ),
            (
                "wrong_agent",
                Some(
                    crate::identity::AgentCertificate::issue(&base.owner, &other_agent)
                        .expect("cert"),
                ),
                false,
                Expect::Failed,
            ),
            (
                "expired",
                Some(
                    crate::identity::AgentCertificate::issue_with_expiry(
                        &base.owner,
                        &base.creator_kp,
                        Some(1),
                    )
                    .expect("cert"),
                ),
                false,
                Expect::Held,
            ),
            ("revoked", None, true, Expect::Failed),
        ];
        for (case, cert, revoked, expect) in cases {
            let mut info = base.info.clone();
            if let Some(cert) = cert {
                seat_bytes(&mut info, &creator, cert);
            }
            assert!(info.is_home_scope(), "[{case}] still a Home scope");
            let mut evidence = anonymous_evidence(&base);
            if revoked {
                evidence.mark_revoked(creator.clone());
            }
            let status = creator_status(&mut info, &creator, &evidence);
            match expect {
                Expect::Failed => assert!(
                    matches!(status, owner_cert::MemberCertStatus::Failed { .. }),
                    "[{case}] must fail definitively, got {status:?}"
                ),
                Expect::Held => assert_eq!(
                    status,
                    owner_cert::MemberCertStatus::DigestPending,
                    "[{case}] the creator's expired certificate holds the seat"
                ),
            }
            assert_eq!(missing_since(&info, &creator), None, "[{case}] no grace");
        }
    }

    #[test]
    fn home_digest_only_seat_stays_digest_pending() {
        let mut home = committed_home();
        let creator = home.creator_hex.clone();
        home.info
            .members_v2
            .get_mut(&creator)
            .expect("creator seat")
            .certificate = None;
        let evidence = anonymous_evidence(&home);
        assert_eq!(
            creator_status(&mut home.info, &creator, &evidence),
            owner_cert::MemberCertStatus::DigestPending
        );
    }

    #[test]
    fn home_scope_needs_committed_home_metadata_policy_and_a_live_group() {
        let base = committed_home();
        let creator = base.creator_hex.clone();
        type Mutation = fn(&mut GroupInfo);
        let cases: Vec<(&str, Mutation)> = vec![
            ("withdrawn", |info: &mut GroupInfo| info.withdrawn = true),
            ("policy_mismatch", |info: &mut GroupInfo| {
                info.policy.discoverability = GroupDiscoverability::ListedToContacts;
            }),
            ("no_home_metadata", |info: &mut GroupInfo| info.home = None),
            ("uncommitted_home_metadata", |info: &mut GroupInfo| {
                if let Some(home) = info.home.as_mut() {
                    home.provisioned_at_ms += 1;
                }
            }),
            ("uncommitted_rename", |info: &mut GroupInfo| {
                info.name = "Renamed".into();
            }),
            ("empty_commit_log", |info: &mut GroupInfo| {
                info.commit_log.clear()
            }),
        ];
        for (case, mutate) in cases {
            let mut info = base.info.clone();
            mutate(&mut info);
            assert!(!info.is_home_scope(), "[{case}] must not be Home scope");
            let evidence = anonymous_evidence(&base);
            let status = creator_status(&mut info, &creator, &evidence);
            assert!(
                matches!(status, owner_cert::MemberCertStatus::InGrace { .. }),
                "[{case}] keeps today's rule, got {status:?}"
            );
        }
    }

    #[test]
    fn home_scope_holds_on_the_seal_working_copy_and_the_serving_probe() {
        let base = committed_home();
        let creator = base.creator_hex.clone();
        let evidence = anonymous_evidence(&base);

        let joiner_kp = crate::identity::AgentKeypair::generate().expect("joiner");
        let joiner_hex = hex::encode(joiner_kp.agent_id().as_bytes());
        let mut next = base.info.clone();
        next.add_member(joiner_hex.clone(), GroupRole::Member, None, None);
        next.set_member_certificate(
            &joiner_hex,
            crate::identity::AgentCertificate::issue(&base.owner, &joiner_kp).expect("cert"),
        )
        .expect("joiner cert binds its seat");
        assert!(!next.state_hash_is_current(), "the seat write is unsealed");
        assert!(next.is_home_scope());
        let verdict = next.owner_cert_verdict(&evidence);
        assert!(verdict.is_all_clean());
        next.seal_commit_with_owner_certs(&base.creator_kp, 2_000, &verdict)
            .expect("the add seals with the creator's announce anonymous");
        assert!(next.state_hash_is_current());
        assert!(next.is_home_scope(), "the new head still covers the Home");

        let mut probe = next.clone();
        probe.members_v2.retain(|agent, _| *agent == creator);
        assert!(!probe.state_hash_is_current(), "the probe trims the roster");
        assert!(probe.is_home_scope());
        assert_eq!(
            creator_status(&mut probe, &creator, &evidence),
            owner_cert::MemberCertStatus::Clean
        );
    }
}
