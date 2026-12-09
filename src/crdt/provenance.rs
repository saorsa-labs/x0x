//! Authenticated operation provenance for task claims/completions.
//!
//! The claimant `AgentId` inside a `TaskItem` is self-asserted data, and the
//! signed transport sender may be a relay, so neither can be the trust root.
//!
//! This module supplies the trust root: every `Claimed`/`Done` element that
//! enters a `TaskItem`'s checkbox OR-Set must carry an [`OpAttestation`] signed
//! by the ML-DSA-65 secret key whose public key hashes to the element's
//! `agent_id` (`AgentId::from_public_key`).
//!
//! ## Non-goals (documented, not silently "fixed")
//!
//! Provenance defeats *impersonation*. It does NOT provide exactly-once
//! execution, mutual exclusion under partition, or anti-squatting (an attacker
//! signing under their own valid key with `ts=1` is authenticated and wins their
//! own claim early — a fairness/liveness concern, out of scope here).

use crate::crdt::{CheckboxState, CrdtError, Result, TaskId, TaskListId};
use crate::gossip::SigningContext;
use crate::identity::AgentId;
use ant_quic::crypto::raw_public_keys::pqc::{verify_with_ml_dsa, MlDsaSignature};
use ant_quic::MlDsaPublicKey;
use saorsa_gossip_crdt_sync::OrSet;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Domain separator for claim attestations.
///
/// Prevents a claim signature being replayed as a completion (or as any other
/// signed context in the crate). Pinned at v2 (binds list/topic scope); a
/// layout change bumps the suffix so old attestations fail verification rather
/// than silently re-binding.
pub const CLAIM_DOMAIN: &[u8] = b"x0x.task.claim.v2";

/// Domain separator for completion attestations. See [`CLAIM_DOMAIN`].
pub const COMPLETE_DOMAIN: &[u8] = b"x0x.task.complete.v2";

/// Domain separator for signed ADR-0040 task ownership transfers (v2 binds
/// `prev_hash` to hash-chain each hop to its exact predecessor).
pub const OWNERSHIP_TRANSFER_DOMAIN: &[u8] = b"x0x.task.transfer.v2";

/// Domain separator for v3 ownership-transfer hops that embed a signed
/// historical group-epoch membership proof (issue #2300). The proof digest is
/// appended to the canonical signed bytes, so a relay cannot strip or swap a
/// hop's proof without breaking its ML-DSA-65 signature. Hops without a proof
/// keep signing under [`OWNERSHIP_TRANSFER_DOMAIN`], so existing v2 chains and
/// non-group lists are unaffected.
pub const OWNERSHIP_TRANSFER_DOMAIN_V3: &[u8] = b"x0x.task.transfer.v3";

/// Domain separator for [`transfer_membership_proof_digest`].
pub const TRANSFER_MEMBERSHIP_PROOF_DOMAIN: &[u8] = b"x0x.task.transfer.proof.v1";

/// Upper bound on roster entries one hop's membership proof may carry (a
/// group larger than this falls back to unproven v2 hops). Bounds wire-frame
/// size and verification cost — a worst-case 64-hop chain of proven hops must
/// stay well under the 4 MiB gossip frame cap, since one chain is never split
/// across frames. Enforced at signing AND at verification, so an oversized
/// proof fails closed everywhere.
pub const MAX_PROOF_ROSTER_ENTRIES: usize = 64;

/// Maximum length of an ownership transfer chain for a single task (bounds
/// memory and signature verification cost).
pub const MAX_OWNERSHIP_TRANSFERS: usize = 64;

/// Signed historical group-epoch membership proof embedded in a v3 ownership
/// transfer hop (issue #2300).
///
/// Verification ([`verify_transfer_membership_proof`]) is a pure function of
/// `(scope, proof, from_agent, to_agent)`:
///
/// 1. `TaskListId::from_topic(topic) == scope` binds the proof to this exact
///    list, and the `x0x.group.<group_id>.symphony.<list_id>` topic shape
///    binds the proof to the group that owns the list.
/// 2. **Creator anchor**: the embedded [`crate::groups::GroupGenesis`] must
///    re-derive its own `group_id` (`GroupGenesis::derive_group_id`), that id
///    must equal both the topic's `<group_id>` and `commit.group_id`, and
///    `commit.committed_by` must BE `genesis.creator_agent_id`. A
///    `GroupStateCommit` is only internally consistent
///    ([`crate::groups::GroupStateCommit::verify_structure`] checks signature
///    and state-hash, not authority), so without this anchor any keypair could
///    self-assert a roster of sybils under this group's id; the group id IS a
///    BLAKE3 hash over `(creator, created_at, nonce)`, so forging a commit
///    that passes requires the creator's signing key or a hash preimage.
/// 3. `commit.verify_structure()` checks the ML-DSA-65 signature and the
///    state-hash consistency, and withdrawn commits are rejected.
/// 4. The digest-only roster projection must re-derive `commit.roster_root`
///    (the root is covered by the signed state hash); entries carrying
///    certificate bytes or oversized fields are rejected.
/// 5. The committer must be an `Active` `Owner`/`Admin` in the embedded
///    roster, and both `from_agent` and `to_agent` must be `Active` members
///    at that committed epoch.
///
/// No mutable current membership is consulted, so chain validity stays a pure
/// join-semilattice input and replicas converge across cold joins, restarts,
/// and membership churn. Residual boundary: a malicious group CREATOR can
/// still mint proofs for rosters of their own choosing (they could already
/// rewrite their group's roster), and only creator-signed commits qualify as
/// anchors — groups whose current commits are signed by later admins fall back
/// to unproven v2 hops until a delegation-chain anchor ships.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferMembershipProof {
    /// Full task-list topic string (`x0x.group.<group_id>.symphony.<list_id>`).
    pub topic: String,
    /// The group's immutable genesis record; its derived id anchors
    /// `commit.committed_by` to the group creator.
    pub genesis: crate::groups::GroupGenesis,
    /// Signed group state commit at the membership epoch the hop was signed in.
    pub commit: crate::groups::GroupStateCommit,
    /// Digest-only roster projection re-deriving `commit.roster_root`.
    pub roster: std::collections::BTreeMap<String, ProofRosterEntry>,
}

/// One roster seat inside a [`TransferMembershipProof`].
///
/// A dedicated type rather than `RosterMemberSnapshot`, for two reasons:
/// the snapshot's optional fields are `skip_serializing_if`, which the
/// positional bincode `{topic}/ownership` frames cannot round-trip (serialize
/// skips the field, deserialize still expects it), and it carries an optional
/// `certificate` byte blob that a proof must never transport. Every field here
/// is always encoded, and there is structurally no certificate to stuff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofRosterEntry {
    /// The seat's role at the committed epoch.
    pub role: crate::groups::GroupRole,
    /// The seat's membership state at the committed epoch.
    pub state: crate::groups::GroupMemberState,
    /// TreeKEM key-package incarnation hash, when the snapshot carried one.
    pub treekem_key_package_hash: Option<String>,
    /// ADR-0038 certificate digest, when the seat carried one (it feeds the
    /// signed `roster_root`).
    pub certificate_digest: Option<String>,
}

impl ProofRosterEntry {
    /// Project a [`crate::groups::RosterMemberSnapshot`] into proof form,
    /// dropping any carried certificate bytes.
    #[must_use]
    pub fn from_snapshot(snap: &crate::groups::RosterMemberSnapshot) -> Self {
        Self {
            role: snap.role,
            state: snap.state,
            treekem_key_package_hash: snap.treekem_key_package_hash.clone(),
            certificate_digest: snap.certificate_digest.clone(),
        }
    }
}

/// Re-derive the signed roster root from a proof's entries, mirroring
/// [`crate::groups::roster_root_of_projection`].
#[must_use]
fn roster_root_of_proof(roster: &std::collections::BTreeMap<String, ProofRosterEntry>) -> String {
    let mut entries: Vec<(
        &str,
        crate::groups::GroupRole,
        crate::groups::GroupMemberState,
        Option<String>,
    )> = roster
        .iter()
        .map(|(id, e)| (id.as_str(), e.role, e.state, e.certificate_digest.clone()))
        .collect();
    crate::groups::state_commit::roster_root_from_entries(&mut entries)
}

impl std::hash::Hash for TransferMembershipProof {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        state.write(&transfer_membership_proof_digest(self));
    }
}

fn update_len_prefixed(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    hasher.update(&(bytes.len() as u32).to_le_bytes());
    hasher.update(bytes);
}

/// `None` and `Some("")` hash differently (presence byte), so a relay cannot
/// toggle an optional field between the two without breaking the hop
/// signature — `PartialEq` distinguishes them, and two unequal hops that both
/// verify would break merge commutativity.
fn update_opt_len_prefixed(hasher: &mut blake3::Hasher, value: Option<&str>) {
    match value {
        None => {
            hasher.update(&[0u8]);
        }
        Some(s) => {
            hasher.update(&[1u8]);
            update_len_prefixed(hasher, s.as_bytes());
        }
    }
}

/// BLAKE3 digest binding a [`TransferMembershipProof`] into a v3 hop's signed
/// bytes. An explicit canonical field-by-field encoding covering EVERY field
/// of the proof — topic, full genesis, full commit, and every roster entry
/// including `treekem_key_package_hash` and `certificate_digest` (fields the
/// signed `roster_root` does not pin). Any relay mutation of any proof byte
/// therefore breaks the hop's ML-DSA-65 signature, which keeps
/// [`merge_ownership_chains`] strictly commutative (two hops that compare
/// unequal can never both verify). Field-by-field rather than a serialized
/// struct so the digest stays reproducible across future serde layout changes.
#[must_use]
pub fn transfer_membership_proof_digest(proof: &TransferMembershipProof) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(TRANSFER_MEMBERSHIP_PROOF_DOMAIN);
    update_len_prefixed(&mut h, proof.topic.as_bytes());
    update_len_prefixed(&mut h, proof.genesis.group_id.as_bytes());
    update_len_prefixed(&mut h, proof.genesis.creator_agent_id.as_bytes());
    h.update(&proof.genesis.created_at.to_le_bytes());
    update_len_prefixed(&mut h, proof.genesis.creation_nonce.as_bytes());
    update_len_prefixed(&mut h, proof.commit.group_id.as_bytes());
    h.update(&proof.commit.revision.to_le_bytes());
    update_opt_len_prefixed(&mut h, proof.commit.prev_state_hash.as_deref());
    update_len_prefixed(&mut h, proof.commit.roster_root.as_bytes());
    update_len_prefixed(&mut h, proof.commit.policy_hash.as_bytes());
    update_len_prefixed(&mut h, proof.commit.public_meta_hash.as_bytes());
    update_opt_len_prefixed(&mut h, proof.commit.security_binding.as_deref());
    h.update(&[u8::from(proof.commit.withdrawn)]);
    update_len_prefixed(&mut h, proof.commit.state_hash.as_bytes());
    update_len_prefixed(&mut h, proof.commit.committed_by.as_bytes());
    h.update(&proof.commit.committed_at.to_le_bytes());
    update_len_prefixed(&mut h, proof.commit.signer_public_key.as_bytes());
    update_len_prefixed(&mut h, proof.commit.signature.as_bytes());
    h.update(&(proof.roster.len() as u64).to_le_bytes());
    for (member_id, entry) in &proof.roster {
        update_len_prefixed(&mut h, member_id.as_bytes());
        h.update(&[
            crate::groups::state_commit::role_byte(entry.role),
            crate::groups::state_commit::state_byte(entry.state),
        ]);
        update_opt_len_prefixed(&mut h, entry.treekem_key_package_hash.as_deref());
        update_opt_len_prefixed(&mut h, entry.certificate_digest.as_deref());
    }
    *h.finalize().as_bytes()
}

/// Parse the `<group_id>` out of a group-scoped task-list topic
/// (`x0x.group.<group_id>.symphony.<list_id>`). Mirrors the server-side
/// parser: the group id is a single dot-free segment.
#[must_use]
fn group_id_of_task_topic(topic: &str) -> Option<&str> {
    let rest = topic.strip_prefix("x0x.group.")?;
    let (group_id, list_id) = rest.split_once(".symphony.")?;
    if group_id.is_empty() || list_id.is_empty() || group_id.contains('.') || list_id.contains('.')
    {
        return None;
    }
    Some(group_id)
}

/// Longest string field accepted inside a proof (member ids, hashes, digests
/// and nonces are 64-hex; roles/states are bytes). Bounds what a relay-visible
/// proof can carry per field.
const MAX_PROOF_FIELD_CHARS: usize = 128;

/// Longest accepted proof topic (`x0x.group.<64-hex>.symphony.<list_id>`).
const MAX_PROOF_TOPIC_CHARS: usize = 512;

/// Longest accepted commit `security_binding` (a composite hash string).
const MAX_PROOF_BINDING_CHARS: usize = 1024;

/// Verify a [`TransferMembershipProof`] for one hop. Pure function of its
/// arguments — see the type-level docs for the exact checks. Never panics.
#[must_use]
pub fn verify_transfer_membership_proof(
    scope: &TaskListId,
    proof: &TransferMembershipProof,
    from_agent: &AgentId,
    to_agent: &AgentId,
) -> bool {
    use crate::groups::{GroupGenesis, GroupMemberState, GroupRole};
    if proof.roster.len() > MAX_PROOF_ROSTER_ENTRIES {
        return false;
    }
    if proof.roster.iter().any(|(member_id, entry)| {
        member_id.len() > MAX_PROOF_FIELD_CHARS
            // An `Unknown` role/state is `skip_serializing`: a merged chain
            // holding one could never be re-encoded (sidecar save, ownership
            // frame), bricking persistence and re-publish. Refuse it on ANY
            // seat, not just from/to/committer.
            || entry.role == GroupRole::Unknown
            || entry.state == GroupMemberState::Unknown
            || entry
                .treekem_key_package_hash
                .as_ref()
                .is_some_and(|s| s.len() > MAX_PROOF_FIELD_CHARS)
            || entry
                .certificate_digest
                .as_ref()
                .is_some_and(|s| s.len() > MAX_PROOF_FIELD_CHARS)
    }) {
        return false;
    }
    // Relay-visible string fields are bounded so a hop cannot be stuffed past
    // the gossip frame cap without breaking its signature anyway.
    if proof.topic.len() > MAX_PROOF_TOPIC_CHARS
        || proof.genesis.group_id.len() > MAX_PROOF_FIELD_CHARS
        || proof.genesis.creator_agent_id.len() > MAX_PROOF_FIELD_CHARS
        || proof.genesis.creation_nonce.len() > MAX_PROOF_FIELD_CHARS
        || proof.commit.group_id.len() > MAX_PROOF_FIELD_CHARS
        || proof
            .commit
            .prev_state_hash
            .as_ref()
            .is_some_and(|s| s.len() > MAX_PROOF_FIELD_CHARS)
        || proof.commit.roster_root.len() > MAX_PROOF_FIELD_CHARS
        || proof.commit.policy_hash.len() > MAX_PROOF_FIELD_CHARS
        || proof.commit.public_meta_hash.len() > MAX_PROOF_FIELD_CHARS
        || proof
            .commit
            .security_binding
            .as_ref()
            .is_some_and(|s| s.len() > MAX_PROOF_BINDING_CHARS)
        || proof.commit.state_hash.len() > MAX_PROOF_FIELD_CHARS
        || proof.commit.committed_by.len() > MAX_PROOF_FIELD_CHARS
    {
        return false;
    }
    if TaskListId::from_topic(&proof.topic) != *scope {
        return false;
    }
    let Some(group_id) = group_id_of_task_topic(&proof.topic) else {
        return false;
    };
    // Creator anchor: group_id is a hash over the genesis fields, so only the
    // creator's key can sign a commit that passes all three equalities.
    if GroupGenesis::derive_group_id(
        &proof.genesis.creator_agent_id,
        proof.genesis.created_at,
        &proof.genesis.creation_nonce,
    ) != proof.genesis.group_id
    {
        return false;
    }
    if group_id != proof.genesis.group_id || proof.commit.group_id != proof.genesis.group_id {
        return false;
    }
    if proof.commit.committed_by != proof.genesis.creator_agent_id {
        return false;
    }
    if proof.commit.withdrawn {
        return false;
    }
    if proof.commit.verify_structure().is_err() {
        return false;
    }
    if roster_root_of_proof(&proof.roster) != proof.commit.roster_root {
        return false;
    }
    let committer_authorized = proof
        .roster
        .get(&proof.commit.committed_by)
        .is_some_and(|s| {
            s.state == GroupMemberState::Active
                && matches!(s.role, GroupRole::Owner | GroupRole::Admin)
        });
    let is_active = |agent: &AgentId| {
        proof
            .roster
            .get(&hex::encode(agent.as_bytes()))
            .is_some_and(|s| s.state == GroupMemberState::Active)
    };
    committer_authorized && is_active(from_agent) && is_active(to_agent)
}

/// Signed ownership transfer record (ADR-0040): the current `owner_agent`
/// signs a monotonic `seq` chained via `prev_hash` handing ownership of
/// `task_id` in `scope` to `to_agent`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TaskOwnershipTransfer {
    /// 1-based monotonic transfer sequence number starting from `created_by`.
    pub seq: u64,
    /// BLAKE3 link hash of the immediately preceding transfer (`[0u8; 32]` for `seq == 1`).
    pub prev_hash: [u8; 32],
    /// Current owner signing the handoff (`AgentId::from_public_key(signer_public_key)`).
    pub from_agent: AgentId,
    /// New owner receiving the task.
    pub to_agent: AgentId,
    /// Transfer timestamp in Unix milliseconds.
    pub transferred_at_ms: u64,
    /// ML-DSA-65 public key bytes whose hash equals `from_agent`.
    pub signer_public_key: Vec<u8>,
    /// ML-DSA-65 signature over this hop's canonical bytes
    /// ([`canonical_transfer_bytes`] for a v2 hop, [`canonical_transfer_bytes_v3`]
    /// for a hop carrying a membership proof).
    pub signature: Vec<u8>,
    /// Signed group-epoch membership proof for this hop (issue #2300). `None`
    /// on v2 hops and on lists not scoped to a group. Its digest is inside the
    /// signed bytes when present.
    #[serde(default)]
    pub membership_proof: Option<TransferMembershipProof>,
}

/// Canonical signed bytes for a [`TaskOwnershipTransfer`].
#[must_use]
pub fn canonical_transfer_bytes(
    scope: &TaskListId,
    task_id: &TaskId,
    seq: u64,
    prev_hash: &[u8; 32],
    from_agent: &AgentId,
    to_agent: &AgentId,
    transferred_at_ms: u64,
) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(OWNERSHIP_TRANSFER_DOMAIN.len() + 32 + 32 + 8 + 32 + 32 + 32 + 8);
    out.extend_from_slice(OWNERSHIP_TRANSFER_DOMAIN);
    out.extend_from_slice(scope.as_bytes());
    out.extend_from_slice(task_id.as_bytes());
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(prev_hash);
    out.extend_from_slice(from_agent.as_bytes());
    out.extend_from_slice(to_agent.as_bytes());
    out.extend_from_slice(&transferred_at_ms.to_be_bytes());
    out
}

/// Canonical signed bytes for a v3 [`TaskOwnershipTransfer`] hop carrying a
/// membership proof: the v2 layout under [`OWNERSHIP_TRANSFER_DOMAIN_V3`] with
/// the 32-byte [`transfer_membership_proof_digest`] appended.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn canonical_transfer_bytes_v3(
    scope: &TaskListId,
    task_id: &TaskId,
    seq: u64,
    prev_hash: &[u8; 32],
    from_agent: &AgentId,
    to_agent: &AgentId,
    transferred_at_ms: u64,
    proof_digest: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        OWNERSHIP_TRANSFER_DOMAIN_V3.len() + 32 + 32 + 8 + 32 + 32 + 32 + 8 + 32,
    );
    out.extend_from_slice(OWNERSHIP_TRANSFER_DOMAIN_V3);
    out.extend_from_slice(scope.as_bytes());
    out.extend_from_slice(task_id.as_bytes());
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(prev_hash);
    out.extend_from_slice(from_agent.as_bytes());
    out.extend_from_slice(to_agent.as_bytes());
    out.extend_from_slice(&transferred_at_ms.to_be_bytes());
    out.extend_from_slice(proof_digest);
    out
}

/// The bytes a hop's signature covers: v2 canonical bytes for a hop without a
/// proof, v3 canonical bytes (proof digest appended) for a hop with one.
#[must_use]
fn hop_signable_bytes(
    scope: &TaskListId,
    task_id: &TaskId,
    transfer: &TaskOwnershipTransfer,
) -> Vec<u8> {
    match &transfer.membership_proof {
        None => canonical_transfer_bytes(
            scope,
            task_id,
            transfer.seq,
            &transfer.prev_hash,
            &transfer.from_agent,
            &transfer.to_agent,
            transfer.transferred_at_ms,
        ),
        Some(proof) => canonical_transfer_bytes_v3(
            scope,
            task_id,
            transfer.seq,
            &transfer.prev_hash,
            &transfer.from_agent,
            &transfer.to_agent,
            transfer.transferred_at_ms,
            &transfer_membership_proof_digest(proof),
        ),
    }
}

/// Cryptographic link hash binding a successor [`TaskOwnershipTransfer`] to its
/// exact predecessor (`blake3(hop signable bytes || signature)`). A v2 hop
/// hashes exactly as before this field existed, so existing chains keep their
/// link hashes.
#[must_use]
pub fn transfer_link_hash(
    scope: &TaskListId,
    task_id: &TaskId,
    transfer: &TaskOwnershipTransfer,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&hop_signable_bytes(scope, task_id, transfer));
    hasher.update(&transfer.signature);
    *hasher.finalize().as_bytes()
}

/// Sign a [`TaskOwnershipTransfer`] using the current owner's [`SigningContext`].
///
/// When `membership_proof` is `Some`, the hop signs the v3 canonical bytes
/// with the proof digest bound in; the proof is verified against
/// `(scope, from_agent, to_agent)` before signing so an invalid proof can
/// never be minted locally.
///
/// # Errors
///
/// Returns [`CrdtError::Gossip`] if `signing.agent_id` differs from
/// `from_agent`, the membership proof fails verification, or ML-DSA signing
/// fails.
#[allow(clippy::too_many_arguments)]
pub fn sign_ownership_transfer(
    signing: &SigningContext,
    scope: &TaskListId,
    task_id: &TaskId,
    seq: u64,
    prev_hash: [u8; 32],
    from_agent: AgentId,
    to_agent: AgentId,
    transferred_at_ms: u64,
    membership_proof: Option<TransferMembershipProof>,
) -> Result<TaskOwnershipTransfer> {
    if signing.agent_id != from_agent {
        return Err(CrdtError::Gossip(
            "only the current task owner can sign an ownership transfer".to_string(),
        ));
    }
    if let Some(proof) = &membership_proof {
        if !verify_transfer_membership_proof(scope, proof, &from_agent, &to_agent) {
            return Err(CrdtError::Gossip(
                "transfer membership proof failed verification at signing".to_string(),
            ));
        }
    }
    let mut transfer = TaskOwnershipTransfer {
        seq,
        prev_hash,
        from_agent,
        to_agent,
        transferred_at_ms,
        signer_public_key: signing.public_key_bytes.clone(),
        signature: Vec::new(),
        membership_proof,
    };
    let bytes = hop_signable_bytes(scope, task_id, &transfer);
    transfer.signature = signing
        .sign(&bytes)
        .map_err(|e| CrdtError::Gossip(format!("task ownership transfer sign failed: {e}")))?;
    Ok(transfer)
}

/// Verify a [`TaskOwnershipTransfer`] against `expected_from_agent`,
/// `expected_prev_hash`, `scope`, and `task_id`.
#[must_use]
pub fn verify_ownership_transfer(
    scope: &TaskListId,
    task_id: &TaskId,
    transfer: &TaskOwnershipTransfer,
    expected_from_agent: &AgentId,
    expected_prev_hash: &[u8; 32],
) -> bool {
    if transfer.from_agent != *expected_from_agent || transfer.prev_hash != *expected_prev_hash {
        return false;
    }
    if let Some(proof) = &transfer.membership_proof {
        if !verify_transfer_membership_proof(scope, proof, &transfer.from_agent, &transfer.to_agent)
        {
            return false;
        }
    }
    let Ok(pk) = MlDsaPublicKey::from_bytes(&transfer.signer_public_key) else {
        return false;
    };
    if AgentId::from_public_key(&pk) != transfer.from_agent {
        return false;
    }
    let Ok(sig) = MlDsaSignature::from_bytes(&transfer.signature) else {
        return false;
    };
    let bytes = hop_signable_bytes(scope, task_id, transfer);
    verify_with_ml_dsa(&pk, &bytes, &sig).is_ok()
}

/// Validate a contiguous, hash-chained ownership transfer chain starting from
/// `created_by`.
///
/// Pure function of `(scope, task_id, created_by, chain)` — never depends on
/// local state or mutable group membership so every replica agrees on validity
/// across cold joins, restarts, and membership churn. Fails closed (`None`) if
/// the chain exceeds [`MAX_OWNERSHIP_TRANSFERS`], contains a self-transfer
/// (`from_agent == to_agent`), has non-contiguous `seq` numbers, breaks
/// `prev_hash` chaining, regresses in timestamp, or contains any invalid
/// ML-DSA-65 signature.
#[must_use]
pub fn validate_ownership_chain(
    scope: &TaskListId,
    task_id: &TaskId,
    created_by: AgentId,
    chain: &[TaskOwnershipTransfer],
) -> Option<Vec<TaskOwnershipTransfer>> {
    if chain.len() > MAX_OWNERSHIP_TRANSFERS {
        return None;
    }
    let mut valid = Vec::with_capacity(chain.len());
    let mut cur_owner = created_by;
    let mut expected_prev = [0u8; 32];
    let mut prev_ts = 0u64;
    for (idx, tr) in chain.iter().enumerate() {
        let expected_seq = u64::try_from(idx).unwrap_or(0) + 1;
        if tr.seq != expected_seq
            || tr.from_agent == tr.to_agent
            || tr.transferred_at_ms < prev_ts
            || !verify_ownership_transfer(scope, task_id, tr, &cur_owner, &expected_prev)
        {
            return None;
        }
        expected_prev = transfer_link_hash(scope, task_id, tr);
        cur_owner = tr.to_agent;
        prev_ts = tr.transferred_at_ms;
        valid.push(tr.clone());
    }
    Some(valid)
}

/// Validate a non-empty ownership transfer chain internally (using
/// `chain[0].from_agent` as the tentative root) before the corresponding
/// `TaskItem` has arrived via delta sync. Before becoming active, callers MUST
/// still anchor the chain against `task.created_by()` via
/// [`validate_ownership_chain`].
#[must_use]
pub fn validate_ownership_chain_unanchored(
    scope: &TaskListId,
    task_id: &TaskId,
    chain: &[TaskOwnershipTransfer],
) -> Option<Vec<TaskOwnershipTransfer>> {
    let first = chain.first()?;
    validate_ownership_chain(scope, task_id, first.from_agent, chain)
}

fn distinct_signer_count(chain: &[TaskOwnershipTransfer]) -> usize {
    let mut seen = std::collections::HashSet::with_capacity(chain.len());
    for tr in chain {
        seen.insert(tr.from_agent);
    }
    seen.len()
}

/// DISTINCT signers over the chain's CONTIGUOUS membership-proven prefix
/// (counting stops at the first hop without a proof); rationale in
/// [`merge_ownership_chains`] rule 2.
fn distinct_proven_prefix_signer_count(chain: &[TaskOwnershipTransfer]) -> usize {
    let mut seen = std::collections::HashSet::with_capacity(chain.len());
    for tr in chain {
        if tr.membership_proof.is_none() {
            break;
        }
        seen.insert(tr.from_agent);
    }
    seen.len()
}

/// Deterministic chain strength used by merge and by the pending-candidate
/// eviction in `TaskList`: `(proven_prefix_signers, 0)` when the proven
/// prefix is non-empty, else `(0, distinct_signers)`. Pure function of the
/// chain contents; rationale in [`merge_ownership_chains`] rules 2–3.
#[must_use]
pub(crate) fn chain_rank(chain: &[TaskOwnershipTransfer]) -> (usize, usize) {
    let proven = distinct_proven_prefix_signer_count(chain);
    (
        proven,
        if proven > 0 {
            0
        } else {
            distinct_signer_count(chain)
        },
    )
}

/// Deterministically merge two ownership transfer chains into a convergent
/// join-semilattice:
///
/// 1. Both inputs are validated purely cryptographically via
///    [`validate_ownership_chain`] (no dependence on local state or mutable
///    current roster), guaranteeing commutativity, associativity, idempotency,
///    and full convergence across cold joins, restarts, and membership churn.
/// 2. Higher DISTINCT signer count over the CONTIGUOUS membership-proven
///    prefix strictly wins (issue #2300): a v3 hop carries a signed
///    group-epoch membership proof binding BOTH `from_agent` and `to_agent`
///    to `Active` seats at a committed epoch, so an offline sybil key
///    (`A -> S1 -> S2 -> X`) can never appear in a proven hop — a settled
///    proven chain cannot be outranked by any unproven sybil fork, however
///    many throwaway signers it grinds. Prefix-contiguous and
///    distinct-signer, so neither splicing sybil v2 hops around a proven hop
///    nor colluders bouncing a task between themselves gains rank, and while
///    the prefix is non-empty unproven hops add nothing at all (the second
///    rank component is pinned to 0).
/// 3. On all-unproven chains, higher distinct-signer count
///    (`HashSet<from_agent>.len()`) strictly wins: once a recipient has signed
///    an onward handoff (`A -> B -> C`, 2 distinct signers), a solo non-sybil
///    former owner `A` (1 signer) cannot roll back the chain by key-grinding
///    `to_agent` or backdating `A -> X`.
/// 4. At equal rank, chains are ordered lexicographically by
///    `Reverse((to_agent, signature))` at each hop: prefix extensions always
///    win (`Some > None`), and true equivocations at earliest fork index `k`
///    resolve deterministically without timestamps or post-fork bounce length.
///
/// ## Documented boundary (v0.63.0)
///
/// A proof pins membership at its signing epoch, not authority over this task:
/// `k >= 2` colluding ACTIVE roster members can still construct a competing
/// proven chain among themselves, and a malicious `Owner`/`Admin` can commit
/// (and prove) rosters of their own group. Proofs eliminate the offline-sybil
/// and non-member `to_agent` boundaries of v0.62.0; collusion among genuinely
/// admitted members remains out of scope.
#[must_use]
pub fn merge_ownership_chains(
    scope: &TaskListId,
    task_id: &TaskId,
    created_by: AgentId,
    local: &[TaskOwnershipTransfer],
    remote: &[TaskOwnershipTransfer],
) -> Vec<TaskOwnershipTransfer> {
    let a = validate_ownership_chain(scope, task_id, created_by, local).unwrap_or_default();
    let b = validate_ownership_chain(scope, task_id, created_by, remote).unwrap_or_default();
    if b.is_empty() {
        return a;
    }
    if a.is_empty() {
        return b;
    }
    match chain_rank(&a).cmp(&chain_rank(&b)) {
        std::cmp::Ordering::Greater => return a,
        std::cmp::Ordering::Less => return b,
        std::cmp::Ordering::Equal => {}
    }
    for (ta, tb) in a.iter().zip(b.iter()) {
        if ta != tb {
            let cmp = ta
                .to_agent
                .as_bytes()
                .cmp(tb.to_agent.as_bytes())
                .then_with(|| ta.signature.as_slice().cmp(tb.signature.as_slice()));
            return if cmp == std::cmp::Ordering::Greater {
                b
            } else {
                a
            };
        }
    }
    if b.len() > a.len() {
        b
    } else {
        a
    }
}

/// The kind of operation an attestation covers. Determines the domain separator
/// in [`canonical_op_bytes`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum OpKind {
    /// A task claim (`Empty`/`Claimed` → `Claimed`).
    Claim,
    /// A task completion (`Claimed` → `Done`).
    Complete,
}

impl OpKind {
    /// The domain-separator bytes for this operation kind.
    #[must_use]
    pub fn domain(self) -> &'static [u8] {
        match self {
            OpKind::Claim => CLAIM_DOMAIN,
            OpKind::Complete => COMPLETE_DOMAIN,
        }
    }
}

/// A self-contained attestation that `author_agent_id` authorized an operation.
///
/// Carried alongside the corresponding `Claimed`/`Done` checkbox element so it
/// survives delta replication and historical state sync. Verification
/// ([`verify_attestation`]) needs only this struct plus the element's fields —
/// it is independent of the transport signer, so a relayed operation verifies
/// exactly like a direct one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpAttestation {
    /// The agent asserting the operation. MUST equal
    /// `AgentId::from_public_key(author_public_key)` and the element's
    /// `agent_id`; checked at verification.
    pub author_agent_id: AgentId,
    /// ML-DSA-65 public key bytes whose hash equals `author_agent_id`.
    pub author_public_key: Vec<u8>,
    /// ML-DSA-65 signature over [`canonical_op_bytes`] under the matching
    /// secret key.
    pub signature: Vec<u8>,
}

/// Deterministic, fixed-width byte layout that is both signed and verified.
///
/// Layout: `domain || scope (32) || task_id (32) || agent_id (32) || timestamp_ms (8, BE)`.
///
/// All fields are fixed-width, so the encoding is unambiguous and
/// cross-replica stable. The `peer_id`/`seq` OR-Set tag is intentionally NOT
/// included: the attestation binds the *operation* (who claimed/completed which
/// task at what time), not the delivery channel, so an attestation can be keyed
/// by its `CheckboxState` value rather than by an OR-Set tag (which the OR-Set
/// does not expose after `merge_state`).
///
/// **Scope binding (v2):** the list/topic scope (`TaskListId`, 32 bytes) is
/// mixed into the signed bytes. A valid attestation signed for list A fails
/// verification when checked against list B's scope, preventing cross-list
/// replay of a valid claim into a different task list that happens to share the
/// same `TaskId`.
#[must_use]
pub fn canonical_op_bytes(
    kind: OpKind,
    scope: &TaskListId,
    task_id: &TaskId,
    agent_id: &AgentId,
    timestamp_ms: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(kind.domain().len() + 32 + 32 + 32 + 8);
    out.extend_from_slice(kind.domain());
    out.extend_from_slice(scope.as_bytes());
    out.extend_from_slice(task_id.as_bytes());
    out.extend_from_slice(agent_id.as_bytes());
    out.extend_from_slice(&timestamp_ms.to_be_bytes());
    out
}

/// Produce an attestation for an operation using the local agent's key material.
///
/// `agent_id` MUST be the local agent (equal to `signing.agent_id`); claims and
/// completions are self-signed. The returned attestation's `author_agent_id` is
/// the signing context's agent id and its public key is the context's public
/// key, so the binding `from_public_key == author_agent_id` holds by
/// construction.
///
/// # Errors
///
/// Returns [`CrdtError::Gossip`] if signing fails, or if `agent_id` does not
/// match the signing context's agent (a misuse indicating the caller tried to
/// attest as a different agent).
pub fn sign_attestation(
    signing: &SigningContext,
    kind: OpKind,
    scope: &TaskListId,
    task_id: &TaskId,
    agent_id: &AgentId,
    timestamp_ms: u64,
) -> Result<OpAttestation> {
    if *agent_id != signing.agent_id {
        return Err(CrdtError::Gossip(format!(
            "attestation agent_id mismatch: element claims {} but signing context is {}",
            hex::encode(agent_id.as_bytes()),
            hex::encode(signing.agent_id.as_bytes())
        )));
    }
    let msg = canonical_op_bytes(kind, scope, task_id, agent_id, timestamp_ms);
    let signature = signing
        .sign(&msg)
        .map_err(|e| CrdtError::Gossip(format!("attestation sign failed: {e:?}")))?;
    Ok(OpAttestation {
        author_agent_id: signing.agent_id,
        author_public_key: signing.public_key_bytes.clone(),
        signature,
    })
}

/// Verify an attestation against an operation's fields.
///
/// Returns `true` only if ALL hold:
/// 1. `author_public_key` parses as a valid ML-DSA-65 key,
/// 2. `AgentId::from_public_key(author_public_key)` equals both
///    `att.author_agent_id` and the element's `agent_id`,
/// 3. `signature` verifies over [`canonical_op_bytes`] under that key.
///
/// Any failure (forged agent id, bad signature, malformed key) returns `false`.
/// This function never panics.
#[must_use]
pub fn verify_attestation(
    att: &OpAttestation,
    kind: OpKind,
    scope: &TaskListId,
    task_id: &TaskId,
    agent_id: &AgentId,
    timestamp_ms: u64,
) -> bool {
    let Ok(pubkey) = MlDsaPublicKey::from_bytes(&att.author_public_key) else {
        return false;
    };
    let derived = AgentId::from_public_key(&pubkey);
    if derived != att.author_agent_id || derived != *agent_id {
        return false;
    }
    let Ok(sig) = MlDsaSignature::from_bytes(&att.signature) else {
        return false;
    };
    let msg = canonical_op_bytes(kind, scope, task_id, agent_id, timestamp_ms);
    verify_with_ml_dsa(&pubkey, &msg, &sig).is_ok()
}

#[must_use]
fn provenance_fields(state: &CheckboxState) -> Option<(OpKind, AgentId, u64)> {
    match state {
        CheckboxState::Claimed {
            agent_id,
            timestamp,
        } => Some((OpKind::Claim, *agent_id, *timestamp)),
        CheckboxState::Done {
            agent_id,
            timestamp,
        } => Some((OpKind::Complete, *agent_id, *timestamp)),
        CheckboxState::Empty => None,
    }
}

/// The admission gate: drop every checkbox element and attestation entry that
/// lacks a valid attestation for `scope`.
///
/// Verifies two sets: every `Claimed`/`Done` element visible in `checkbox`,
/// and every entry in `attestations`, including those a forged tombstone hides
/// from the OR-Set. The attestation map is the authoritative source for
/// resolution (see [`crate::crdt::TaskItem::current_state`]), so a tombstone
/// cannot censor an attested operation.
///
/// Returns the number of unauthenticated elements/entries dropped.
#[must_use]
pub fn purge_unattested_elements(
    scope: &TaskListId,
    task_id: &TaskId,
    checkbox: &mut OrSet<CheckboxState>,
    attestations: &mut BTreeMap<CheckboxState, OpAttestation>,
) -> usize {
    let mut dropped = 0usize;

    let elements: Vec<CheckboxState> = checkbox.elements().into_iter().cloned().collect();
    for state in elements {
        let Some((kind, agent_id, ts)) = provenance_fields(&state) else {
            continue;
        };
        let authenticated = attestations
            .get(&state)
            .is_some_and(|att| verify_attestation(att, kind, scope, task_id, &agent_id, ts));
        if !authenticated {
            let _ = checkbox.remove(&state);
            attestations.remove(&state);
            dropped += 1;
        }
    }

    let attested: Vec<CheckboxState> = attestations.keys().cloned().collect();
    for state in attested {
        let Some((kind, agent_id, ts)) = provenance_fields(&state) else {
            continue;
        };
        let authenticated = attestations
            .get(&state)
            .is_some_and(|att| verify_attestation(att, kind, scope, task_id, &agent_id, ts));
        if !authenticated {
            let _ = checkbox.remove(&state);
            attestations.remove(&state);
            dropped += 1;
        }
    }

    dropped
}

/// Shared fixtures for membership-proof tests here and in `crdt::sync`.
#[cfg(test)]
pub(crate) mod test_support {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::crdt::TaskListId;
    use crate::gossip::SigningContext;
    use crate::groups::{GroupGenesis, GroupMemberState, GroupRole, GroupStateCommit};
    use crate::identity::AgentKeypair;
    use std::collections::BTreeMap;

    pub(crate) fn topic_for(group_id: &str) -> String {
        format!("x0x.group.{group_id}.symphony.board")
    }

    pub(crate) fn active_entry(role: GroupRole) -> ProofRosterEntry {
        ProofRosterEntry {
            role,
            state: GroupMemberState::Active,
            treekem_key_package_hash: None,
            certificate_digest: None,
        }
    }

    pub(crate) fn proof_for(
        topic: &str,
        genesis: &GroupGenesis,
        committer: &AgentKeypair,
        withdrawn: bool,
        members: &[(AgentId, GroupRole)],
    ) -> TransferMembershipProof {
        let mut roster = BTreeMap::new();
        for (aid, role) in members {
            roster.insert(hex::encode(aid.as_bytes()), active_entry(*role));
        }
        let mut entries: Vec<(&str, GroupRole, GroupMemberState, Option<String>)> = roster
            .iter()
            .map(|(id, e)| (id.as_str(), e.role, e.state, e.certificate_digest.clone()))
            .collect();
        let root = crate::groups::state_commit::roster_root_from_entries(&mut entries);
        let commit = GroupStateCommit::sign(
            genesis.group_id.clone(),
            1,
            None,
            root,
            "policy".to_string(),
            "meta".to_string(),
            None,
            withdrawn,
            1_000,
            committer,
        )
        .unwrap();
        TransferMembershipProof {
            topic: topic.to_string(),
            genesis: genesis.clone(),
            commit,
            roster,
        }
    }

    pub(crate) struct ProvenGroup {
        pub(crate) topic: String,
        pub(crate) scope: TaskListId,
        pub(crate) genesis: GroupGenesis,
        pub(crate) kp_a: AgentKeypair,
        pub(crate) signing_a: SigningContext,
        pub(crate) id_a: AgentId,
        pub(crate) signing_b: SigningContext,
        pub(crate) id_b: AgentId,
        pub(crate) proof: TransferMembershipProof,
    }

    pub(crate) fn proven_group() -> ProvenGroup {
        let kp_a = AgentKeypair::generate().unwrap();
        let kp_b = AgentKeypair::generate().unwrap();
        let (id_a, id_b) = (kp_a.agent_id(), kp_b.agent_id());
        let genesis = GroupGenesis::new(hex::encode(id_a.as_bytes()), 1_000);
        let topic = topic_for(&genesis.group_id);
        let scope = TaskListId::from_topic(&topic);
        let proof = proof_for(
            &topic,
            &genesis,
            &kp_a,
            false,
            &[(id_a, GroupRole::Owner), (id_b, GroupRole::Member)],
        );
        ProvenGroup {
            topic,
            scope,
            genesis,
            signing_a: SigningContext::from_keypair(&kp_a),
            kp_a,
            id_a,
            signing_b: SigningContext::from_keypair(&kp_b),
            id_b,
            proof,
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::identity::AgentKeypair;

    fn fresh_signing() -> (SigningContext, AgentId) {
        let kp = AgentKeypair::generate().unwrap();
        let aid = kp.agent_id();
        (SigningContext::from_keypair(&kp), aid)
    }

    fn task_id_for(agent: &AgentId) -> TaskId {
        TaskId::new("provenance-test", agent, 1)
    }

    fn scope() -> TaskListId {
        TaskListId::new([0x5c; 32])
    }

    #[test]
    fn canonical_bytes_are_deterministic() {
        let (_, aid) = fresh_signing();
        let tid = task_id_for(&aid);
        let a = canonical_op_bytes(OpKind::Claim, &scope(), &tid, &aid, 1000);
        let b = canonical_op_bytes(OpKind::Claim, &scope(), &tid, &aid, 1000);
        assert_eq!(a, b, "identical inputs must produce identical bytes");
    }

    #[test]
    fn canonical_bytes_separate_claim_from_complete() {
        let (_, aid) = fresh_signing();
        let tid = task_id_for(&aid);
        let claim = canonical_op_bytes(OpKind::Claim, &scope(), &tid, &aid, 1000);
        let complete = canonical_op_bytes(OpKind::Complete, &scope(), &tid, &aid, 1000);
        assert_ne!(
            claim, complete,
            "claim and complete domains must not collide"
        );
    }

    #[test]
    fn canonical_bytes_bind_timestamp_and_task_and_agent() {
        let (_, aid) = fresh_signing();
        let tid = task_id_for(&aid);
        let base = canonical_op_bytes(OpKind::Claim, &scope(), &tid, &aid, 1000);
        assert_ne!(
            base,
            canonical_op_bytes(OpKind::Claim, &scope(), &tid, &aid, 1001),
            "timestamp must be bound"
        );
        let other_task = TaskId::new("other-task", &aid, 9);
        assert_ne!(
            base,
            canonical_op_bytes(OpKind::Claim, &scope(), &other_task, &aid, 1000),
            "task_id must be bound"
        );
        let (_, other_agent) = fresh_signing();
        assert_ne!(
            base,
            canonical_op_bytes(OpKind::Claim, &scope(), &tid, &other_agent, 1000),
            "agent_id must be bound"
        );
    }

    #[test]
    fn sign_then_verify_roundtrips_true() {
        let (signing, aid) = fresh_signing();
        let tid = task_id_for(&aid);
        let att = sign_attestation(&signing, OpKind::Claim, &scope(), &tid, &aid, 5000).unwrap();
        assert!(
            verify_attestation(&att, OpKind::Claim, &scope(), &tid, &aid, 5000),
            "a validly-signed attestation must verify"
        );
    }

    #[test]
    fn forged_claimant_agent_id_is_rejected() {
        let (attacker_signing, attacker) = fresh_signing();
        let (_, victim) = fresh_signing();
        let tid = task_id_for(&victim);
        let msg = canonical_op_bytes(OpKind::Claim, &scope(), &tid, &victim, 1);
        let signature = attacker_signing.sign(&msg).unwrap();
        let forged = OpAttestation {
            author_agent_id: victim,
            author_public_key: attacker_signing.public_key_bytes.clone(),
            signature,
        };
        assert!(
            !verify_attestation(&forged, OpKind::Claim, &scope(), &tid, &victim, 1),
            "an attacker's key must not verify against a victim agent_id"
        );
        assert_ne!(attacker, victim);
    }

    #[test]
    fn sign_attestation_refuses_to_attest_as_another_agent() {
        let (signing, _) = fresh_signing();
        let (_, other) = fresh_signing();
        let tid = task_id_for(&other);
        let res = sign_attestation(&signing, OpKind::Claim, &scope(), &tid, &other, 1);
        assert!(
            res.is_err(),
            "sign_attestation must refuse to attest as a non-local agent"
        );
    }

    #[test]
    fn forged_signature_is_rejected() {
        let (signing, aid) = fresh_signing();
        let tid = task_id_for(&aid);
        let mut att = sign_attestation(&signing, OpKind::Claim, &scope(), &tid, &aid, 7).unwrap();
        att.signature[0] ^= 0xff;
        assert!(
            !verify_attestation(&att, OpKind::Claim, &scope(), &tid, &aid, 7),
            "a tampered signature must not verify"
        );
    }

    #[test]
    fn malformed_public_key_is_rejected() {
        let (signing, aid) = fresh_signing();
        let tid = task_id_for(&aid);
        let mut att =
            sign_attestation(&signing, OpKind::Complete, &scope(), &tid, &aid, 9).unwrap();
        att.author_public_key = vec![0u8; 7];
        assert!(
            !verify_attestation(&att, OpKind::Complete, &scope(), &tid, &aid, 9),
            "a malformed public key must not verify"
        );
    }

    #[test]
    fn wrong_task_id_does_not_verify() {
        let (signing, aid) = fresh_signing();
        let tid_a = TaskId::new("task-a", &aid, 1);
        let tid_b = TaskId::new("task-b", &aid, 1);
        let att = sign_attestation(&signing, OpKind::Claim, &scope(), &tid_a, &aid, 100).unwrap();
        assert!(
            verify_attestation(&att, OpKind::Claim, &scope(), &tid_a, &aid, 100),
            "original task must verify"
        );
        assert!(
            !verify_attestation(&att, OpKind::Claim, &scope(), &tid_b, &aid, 100),
            "attestation must not transfer to a different task"
        );
    }

    #[test]
    fn wrong_timestamp_does_not_verify() {
        let (signing, aid) = fresh_signing();
        let tid = task_id_for(&aid);
        let att = sign_attestation(&signing, OpKind::Claim, &scope(), &tid, &aid, 100).unwrap();
        assert!(
            !verify_attestation(&att, OpKind::Claim, &scope(), &tid, &aid, 999),
            "a different timestamp must not verify"
        );
    }

    fn claimed(agent: &AgentId, ts: u64) -> CheckboxState {
        CheckboxState::Claimed {
            agent_id: *agent,
            timestamp: ts,
        }
    }

    fn peer_tag(n: u8) -> (saorsa_gossip_types::PeerId, u64) {
        (saorsa_gossip_types::PeerId::new([n; 32]), n as u64)
    }

    #[test]
    fn purge_drops_unattested_keeps_attested() {
        let (signing, aid) = fresh_signing();
        let tid = task_id_for(&aid);
        let (_, rogue) = fresh_signing();

        let good = claimed(&aid, 10);
        let good_att = sign_attestation(&signing, OpKind::Claim, &scope(), &tid, &aid, 10).unwrap();

        let unattested = claimed(&rogue, 5);

        let mut checkbox = OrSet::<CheckboxState>::new();
        checkbox.add(good.clone(), peer_tag(1)).unwrap();
        checkbox.add(unattested.clone(), peer_tag(2)).unwrap();

        let mut attestations = BTreeMap::new();
        attestations.insert(good.clone(), good_att);

        let dropped = purge_unattested_elements(&scope(), &tid, &mut checkbox, &mut attestations);

        assert_eq!(dropped, 1, "exactly the unattested element is dropped");
        let remaining: Vec<CheckboxState> = checkbox.elements().into_iter().cloned().collect();
        assert!(remaining.contains(&good), "attested element survives");
        assert!(
            !remaining.contains(&unattested),
            "unattested element is purged"
        );
        assert!(attestations.contains_key(&good), "good attestation kept");
        assert!(
            !attestations.contains_key(&unattested),
            "orphaned attestation removed"
        );
    }

    #[test]
    fn purge_drops_element_whose_attestation_fails_verification() {
        let (attacker_signing, _) = fresh_signing();
        let (_, victim) = fresh_signing();
        let tid = task_id_for(&victim);

        let forged_element = claimed(&victim, 10);
        let msg = canonical_op_bytes(OpKind::Claim, &scope(), &tid, &victim, 10);
        let signature = attacker_signing.sign(&msg).unwrap();
        let bad_att = OpAttestation {
            author_agent_id: victim,
            author_public_key: attacker_signing.public_key_bytes.clone(),
            signature,
        };

        let mut checkbox = OrSet::<CheckboxState>::new();
        checkbox.add(forged_element.clone(), peer_tag(9)).unwrap();
        let mut attestations = BTreeMap::new();
        attestations.insert(forged_element.clone(), bad_att);

        let dropped = purge_unattested_elements(&scope(), &tid, &mut checkbox, &mut attestations);
        assert_eq!(dropped, 1, "forged-attestation element is dropped");
        assert!(
            checkbox.elements().is_empty(),
            "no element survives a fully-forged set"
        );
    }

    #[test]
    fn scope_is_bound_into_canonical_bytes() {
        let (_, aid) = fresh_signing();
        let tid = task_id_for(&aid);
        let scope_a = TaskListId::new([0xAA; 32]);
        let scope_b = TaskListId::new([0xBB; 32]);
        assert_ne!(
            canonical_op_bytes(OpKind::Claim, &scope_a, &tid, &aid, 1000),
            canonical_op_bytes(OpKind::Claim, &scope_b, &tid, &aid, 1000),
            "different list scopes must produce different canonical bytes"
        );
    }

    #[test]
    fn cross_list_replay_of_a_valid_claim_is_rejected() {
        let (signing, aid) = fresh_signing();
        let tid = task_id_for(&aid);
        let scope_a = TaskListId::new([0xAA; 32]);
        let scope_b = TaskListId::new([0xBB; 32]);

        let att = sign_attestation(&signing, OpKind::Claim, &scope_a, &tid, &aid, 1000).unwrap();
        assert!(
            verify_attestation(&att, OpKind::Claim, &scope_a, &tid, &aid, 1000),
            "attestation verifies in its home list"
        );
        assert!(
            !verify_attestation(&att, OpKind::Claim, &scope_b, &tid, &aid, 1000),
            "a list-A attestation must not verify in list B (cross-list replay blocked)"
        );
    }

    #[test]
    fn purge_drops_element_attested_for_a_different_scope() {
        let (signing, aid) = fresh_signing();
        let tid = task_id_for(&aid);
        let scope_a = TaskListId::new([0xAA; 32]);
        let scope_b = TaskListId::new([0xBB; 32]);

        let elem = claimed(&aid, 100);
        let att = sign_attestation(&signing, OpKind::Claim, &scope_a, &tid, &aid, 100).unwrap();

        let mut checkbox = OrSet::<CheckboxState>::new();
        checkbox.add(elem.clone(), peer_tag(1)).unwrap();
        let mut attestations = BTreeMap::new();
        attestations.insert(elem.clone(), att);

        let dropped = purge_unattested_elements(&scope_b, &tid, &mut checkbox, &mut attestations);
        assert_eq!(dropped, 1, "cross-scope element is purged at admission");
        assert!(
            checkbox.elements().is_empty(),
            "no cross-scope element survives admission"
        );
        assert!(
            attestations.is_empty(),
            "cross-scope attestation entry is removed (not restored)"
        );
    }

    // ---- issue #2300: v3 membership-proof hops ------------------------------

    use super::test_support::{active_entry, proof_for, proven_group, topic_for};
    use crate::groups::{GroupGenesis, GroupRole};

    #[test]
    fn proven_hop_signs_v3_and_validates() {
        let g = proven_group();
        let scope = g.scope;
        let tid = TaskId::new("t", &g.id_a, 1);
        assert!(verify_transfer_membership_proof(
            &scope, &g.proof, &g.id_a, &g.id_b
        ));
        let hop = sign_ownership_transfer(
            &g.signing_a,
            &scope,
            &tid,
            1,
            [0u8; 32],
            g.id_a,
            g.id_b,
            1_000,
            Some(g.proof.clone()),
        )
        .unwrap();
        let chain = validate_ownership_chain(&scope, &tid, g.id_a, std::slice::from_ref(&hop));
        assert!(chain.is_some(), "a proven v3 hop must validate");
    }

    #[test]
    fn stripping_or_swapping_the_proof_breaks_the_signature() {
        let g = proven_group();
        let scope = g.scope;
        let tid = TaskId::new("t", &g.id_a, 1);
        let hop = sign_ownership_transfer(
            &g.signing_a,
            &scope,
            &tid,
            1,
            [0u8; 32],
            g.id_a,
            g.id_b,
            1_000,
            Some(g.proof.clone()),
        )
        .unwrap();

        let mut stripped = hop.clone();
        stripped.membership_proof = None;
        assert!(
            validate_ownership_chain(&scope, &tid, g.id_a, &[stripped]).is_none(),
            "a relay stripping the proof must break the hop signature"
        );

        let mut swapped = hop;
        let mut other = g.proof.clone();
        other.commit.committed_at = 2_000; // different signed commit instance
        swapped.membership_proof = Some(other);
        assert!(
            validate_ownership_chain(&scope, &tid, g.id_a, &[swapped]).is_none(),
            "swapping in a different proof must break the hop signature"
        );
    }

    #[test]
    fn proven_chain_outranks_unproven_sybil_fork_with_more_signers() {
        let g = proven_group();
        let scope = g.scope;
        let tid = TaskId::new("t", &g.id_a, 1);
        let honest_hop = sign_ownership_transfer(
            &g.signing_a,
            &scope,
            &tid,
            1,
            [0u8; 32],
            g.id_a,
            g.id_b,
            1_000,
            Some(g.proof.clone()),
        )
        .unwrap();
        let honest = vec![honest_hop];

        // Offline sybil fork A -> S1 -> S2 -> S3: more distinct signers, no
        // proofs (sybils were never admitted members, so none can be proven).
        let mut sybil = Vec::new();
        let mut cur_owner = g.id_a;
        let mut cur_signing = g.signing_a;
        let mut prev_hash = [0u8; 32];
        for seq in 1..=3u64 {
            let next_kp = AgentKeypair::generate().unwrap();
            let next_id = next_kp.agent_id();
            let hop = sign_ownership_transfer(
                &cur_signing,
                &scope,
                &tid,
                seq,
                prev_hash,
                cur_owner,
                next_id,
                1_000 + seq,
                None,
            )
            .unwrap();
            prev_hash = transfer_link_hash(&scope, &tid, &hop);
            sybil.push(hop);
            cur_owner = next_id;
            cur_signing = SigningContext::from_keypair(&next_kp);
        }
        assert!(validate_ownership_chain(&scope, &tid, g.id_a, &sybil).is_some());

        let m1 = merge_ownership_chains(&scope, &tid, g.id_a, &honest, &sybil);
        let m2 = merge_ownership_chains(&scope, &tid, g.id_a, &sybil, &honest);
        assert_eq!(m1, honest, "proven chain must beat the unproven sybil fork");
        assert_eq!(m1, m2, "merge must stay commutative");
    }

    #[test]
    fn proof_rejects_non_member_endpoints_and_refuses_to_sign() {
        let g = proven_group();
        let scope = g.scope;
        let tid = TaskId::new("t", &g.id_a, 1);
        let outsider = AgentKeypair::generate().unwrap().agent_id();
        assert!(
            !verify_transfer_membership_proof(&scope, &g.proof, &g.id_a, &outsider),
            "a non-member to_agent must fail the proof"
        );
        assert!(
            !verify_transfer_membership_proof(&scope, &g.proof, &outsider, &g.id_b),
            "a non-member from_agent must fail the proof"
        );
        let res = sign_ownership_transfer(
            &g.signing_a,
            &scope,
            &tid,
            1,
            [0u8; 32],
            g.id_a,
            outsider,
            1_000,
            Some(g.proof.clone()),
        );
        assert!(
            res.is_err(),
            "signing must refuse a proof that does not cover both endpoints"
        );
    }

    #[test]
    fn proof_is_bound_to_group_topic_and_scope() {
        let g = proven_group();
        // Same roster/commit, replayed under a topic naming a different group.
        let mut foreign = g.proof.clone();
        foreign.topic = "x0x.group.0badf00d.symphony.board".to_string();
        let foreign_scope = TaskListId::from_topic(&foreign.topic);
        assert!(
            !verify_transfer_membership_proof(&foreign_scope, &foreign, &g.id_a, &g.id_b),
            "commit.group_id must match the group named in the topic"
        );
        // Correct topic, wrong scope (a different list).
        assert!(
            !verify_transfer_membership_proof(
                &TaskListId::from_topic("x0x.group.deadbeef.symphony.other"),
                &g.proof,
                &g.id_a,
                &g.id_b
            ),
            "the proof topic must hash to the validated scope"
        );
        // Non-group topic shapes never verify.
        let mut plain = g.proof.clone();
        plain.topic = "team-sprint".to_string();
        assert!(!verify_transfer_membership_proof(
            &TaskListId::from_topic("team-sprint"),
            &plain,
            &g.id_a,
            &g.id_b
        ));
    }

    #[test]
    fn proof_committer_must_be_the_genesis_creator_and_seated_admin() {
        let g = proven_group();
        // Commit signed by B (a real Member, but not the genesis creator):
        // the creator anchor rejects it even though B is in the roster.
        let kp_b_proof = {
            let kp_b = AgentKeypair::generate().unwrap();
            let id_b = kp_b.agent_id();
            let genesis = GroupGenesis::new(hex::encode(g.id_a.as_bytes()), 1_000);
            let topic = topic_for(&genesis.group_id);
            let proof = proof_for(
                &topic,
                &genesis,
                &kp_b,
                false,
                &[(g.id_a, GroupRole::Owner), (id_b, GroupRole::Admin)],
            );
            (TaskListId::from_topic(&topic), proof, id_b)
        };
        let (scope, proof, id_b) = kp_b_proof;
        assert!(
            !verify_transfer_membership_proof(&scope, &proof, &g.id_a, &id_b),
            "a committer other than the genesis creator must not anchor a proof"
        );
        // Creator-signed commit, but the creator is seated as a plain Member
        // in its own roster: seat gating still applies.
        let demoted = proof_for(
            &g.topic,
            &g.genesis,
            &g.kp_a,
            false,
            &[(g.id_a, GroupRole::Member), (g.id_b, GroupRole::Member)],
        );
        assert!(
            !verify_transfer_membership_proof(&g.scope, &demoted, &g.id_a, &g.id_b),
            "a creator seated below Admin must not anchor a proof"
        );
    }

    /// The review blocker for the first cut of #2300: any keypair could mint
    /// an internally-consistent `GroupStateCommit` with a self-asserted
    /// roster under this group's id. The creator anchor closes it: the group
    /// id is a hash over the genesis fields, so an attacker can neither claim
    /// this group's id with their own genesis nor forge a genesis that
    /// derives it.
    #[test]
    fn self_attested_commit_without_the_creator_key_is_rejected() {
        let g = proven_group();
        let attacker = AgentKeypair::generate().unwrap();
        let attacker_id = attacker.agent_id();
        let sybil = AgentKeypair::generate().unwrap().agent_id();

        // Attacker's own (valid) genesis derives a DIFFERENT group id, so a
        // proof built from it cannot bind to this group's topic.
        let own_genesis = GroupGenesis::new(hex::encode(attacker_id.as_bytes()), 1_000);
        let mut proof = proof_for(
            &own_genesis.group_id.clone(),
            &own_genesis,
            &attacker,
            false,
            &[
                (attacker_id, GroupRole::Owner),
                (g.id_a, GroupRole::Member),
                (sybil, GroupRole::Member),
            ],
        );
        proof.topic = g.topic.clone();
        proof.commit.group_id = g.genesis.group_id.clone();
        assert!(
            !verify_transfer_membership_proof(&g.scope, &proof, &g.id_a, &sybil),
            "an attacker genesis cannot bind to this group's topic"
        );

        // Forged genesis claiming this group's id with the attacker as
        // creator fails the derive check.
        let mut forged = own_genesis.clone();
        forged.group_id = g.genesis.group_id.clone();
        let mut proof = proof_for(
            &g.topic,
            &forged,
            &attacker,
            false,
            &[
                (attacker_id, GroupRole::Owner),
                (g.id_a, GroupRole::Member),
                (sybil, GroupRole::Member),
            ],
        );
        proof.commit.group_id = g.genesis.group_id.clone();
        assert!(
            !verify_transfer_membership_proof(&g.scope, &proof, &g.id_a, &sybil),
            "a genesis that does not re-derive its group id is rejected"
        );
    }

    #[test]
    fn withdrawn_commit_is_rejected() {
        let g = proven_group();
        let withdrawn = proof_for(
            &g.topic,
            &g.genesis,
            &g.kp_a,
            true,
            &[(g.id_a, GroupRole::Owner), (g.id_b, GroupRole::Member)],
        );
        assert!(!verify_transfer_membership_proof(
            &g.scope, &withdrawn, &g.id_a, &g.id_b
        ));
    }

    /// A relay mutating proof fields the signed `roster_root` does not pin
    /// (e.g. `treekem_key_package_hash`) must break the hop signature — this
    /// is what keeps `merge_ownership_chains` strictly commutative: two hops
    /// that compare unequal can never both verify.
    #[test]
    fn relay_mutation_of_unpinned_roster_fields_breaks_the_hop_signature() {
        let g = proven_group();
        let tid = TaskId::new("t", &g.id_a, 1);
        let hop = sign_ownership_transfer(
            &g.signing_a,
            &g.scope,
            &tid,
            1,
            [0u8; 32],
            g.id_a,
            g.id_b,
            1_000,
            Some(g.proof.clone()),
        )
        .unwrap();
        let mut mutated = hop.clone();
        if let Some(proof) = &mut mutated.membership_proof {
            if let Some(snap) = proof.roster.values_mut().next() {
                snap.treekem_key_package_hash = Some("relay-injected".to_string());
            }
        }
        assert_ne!(hop, mutated, "the mutation is visible to PartialEq");
        assert!(
            validate_ownership_chain(&g.scope, &tid, g.id_a, &[mutated]).is_none(),
            "a mutated proof must fail the hop signature (roster_root does not pin this field)"
        );
    }

    #[test]
    fn oversized_proof_roster_or_fields_fail_closed() {
        let g = proven_group();
        let mut proof = g.proof.clone();
        for i in 0..=MAX_PROOF_ROSTER_ENTRIES {
            proof
                .roster
                .insert(format!("{i:064x}"), active_entry(GroupRole::Member));
        }
        assert!(
            !verify_transfer_membership_proof(&g.scope, &proof, &g.id_a, &g.id_b),
            "an oversized roster must fail before any crypto runs"
        );
        let mut stuffed = g.proof.clone();
        if let Some(snap) = stuffed.roster.values_mut().next() {
            snap.treekem_key_package_hash = Some("x".repeat(MAX_PROOF_FIELD_CHARS + 1));
        }
        assert!(
            !verify_transfer_membership_proof(&g.scope, &stuffed, &g.id_a, &g.id_b),
            "an oversized per-entry field must fail closed"
        );
    }

    /// Two colluding proven members bouncing a task between themselves must
    /// not outrank a settled proven chain with more DISTINCT proven signers —
    /// the rank counts signers, not hops, or the post-fork bounce-length
    /// attack the distinct-signer rule closed would return.
    #[test]
    fn proven_bounce_between_two_colluders_does_not_outrank_more_proven_signers() {
        let kp: Vec<AgentKeypair> = (0..4).map(|_| AgentKeypair::generate().unwrap()).collect();
        let ids: Vec<AgentId> = kp.iter().map(AgentKeypair::agent_id).collect();
        let signing: Vec<SigningContext> = kp.iter().map(SigningContext::from_keypair).collect();
        let genesis = GroupGenesis::new(hex::encode(ids[0].as_bytes()), 1_000);
        let topic = topic_for(&genesis.group_id);
        let scope = TaskListId::from_topic(&topic);
        let members: Vec<(AgentId, GroupRole)> = ids
            .iter()
            .enumerate()
            .map(|(i, id)| {
                (
                    *id,
                    if i == 0 {
                        GroupRole::Owner
                    } else {
                        GroupRole::Member
                    },
                )
            })
            .collect();
        let proof = proof_for(&topic, &genesis, &kp[0], false, &members);
        let tid = TaskId::new("t", &ids[0], 1);

        let hop = |signer: usize, seq: u64, prev: [u8; 32], from: usize, to: usize, ts: u64| {
            sign_ownership_transfer(
                &signing[signer],
                &scope,
                &tid,
                seq,
                prev,
                ids[from],
                ids[to],
                ts,
                Some(proof.clone()),
            )
            .unwrap()
        };

        // Colluders A and X bounce: A -> X -> A -> X -> A -> X (6 proven hops,
        // 2 distinct proven signers).
        let mut bounce = Vec::new();
        let mut prev = [0u8; 32];
        for seq in 1..=6u64 {
            let (from, to) = if seq % 2 == 1 { (0, 1) } else { (1, 0) };
            let h = hop(from, seq, prev, from, to, 1_000 + seq);
            prev = transfer_link_hash(&scope, &tid, &h);
            bounce.push(h);
        }

        // Honest handoffs A -> B -> C -> D (3 proven hops, 3 distinct signers).
        let mut honest = Vec::new();
        let mut prev = [0u8; 32];
        for (seq, (from, to)) in [(0usize, 2usize), (2, 3), (3, 1)].iter().enumerate() {
            let h = hop(*from, seq as u64 + 1, prev, *from, *to, 1_000 + seq as u64);
            prev = transfer_link_hash(&scope, &tid, &h);
            honest.push(h);
        }

        assert!(validate_ownership_chain(&scope, &tid, ids[0], &bounce).is_some());
        assert!(validate_ownership_chain(&scope, &tid, ids[0], &honest).is_some());
        assert!(chain_rank(&honest) > chain_rank(&bounce));
        let m1 = merge_ownership_chains(&scope, &tid, ids[0], &honest, &bounce);
        let m2 = merge_ownership_chains(&scope, &tid, ids[0], &bounce, &honest);
        assert_eq!(m1, honest, "more distinct proven signers must win");
        assert_eq!(m1, m2, "merge must stay commutative");
    }

    /// `None` and `Some("")` in optional proof fields must digest differently:
    /// `PartialEq` distinguishes them, so if both verified under one signature
    /// a relay could mint unequal-but-valid hops and break merge
    /// commutativity.
    #[test]
    fn proof_digest_distinguishes_none_from_empty_string() {
        let g = proven_group();
        let base = transfer_membership_proof_digest(&g.proof);
        let mut empty = g.proof.clone();
        if let Some(entry) = empty.roster.values_mut().next() {
            assert!(entry.treekem_key_package_hash.is_none());
            entry.treekem_key_package_hash = Some(String::new());
        }
        assert_ne!(
            base,
            transfer_membership_proof_digest(&empty),
            "None and Some(\"\") must not collide in the signed digest"
        );
    }

    #[test]
    fn dotted_list_id_topic_is_rejected_like_the_server_parser() {
        let g = proven_group();
        let mut proof = g.proof.clone();
        proof.topic = format!("x0x.group.{}.symphony.a.b", g.genesis.group_id);
        let scope = TaskListId::from_topic(&proof.topic);
        assert!(
            !verify_transfer_membership_proof(&scope, &proof, &g.id_a, &g.id_b),
            "a dotted list id is a plain (ungated) list to the server parser and must not prove"
        );
    }

    #[test]
    fn mixed_chain_v2_extension_of_a_proven_prefix_validates() {
        let g = proven_group();
        let scope = g.scope;
        let tid = TaskId::new("t", &g.id_a, 1);
        let hop1 = sign_ownership_transfer(
            &g.signing_a,
            &scope,
            &tid,
            1,
            [0u8; 32],
            g.id_a,
            g.id_b,
            1_000,
            Some(g.proof.clone()),
        )
        .unwrap();
        let back = sign_ownership_transfer(
            &g.signing_b,
            &scope,
            &tid,
            2,
            transfer_link_hash(&scope, &tid, &hop1),
            g.id_b,
            g.id_a,
            2_000,
            None,
        )
        .unwrap();
        let chain = vec![hop1.clone(), back];
        assert!(
            validate_ownership_chain(&scope, &tid, g.id_a, &chain).is_some(),
            "a v2 hop may extend a proven prefix (member without group state)"
        );
        // The unproven tail adds NOTHING to rank (second component pinned to
        // 0 while the proven prefix is non-empty) — the extension still wins
        // against its own prefix, but only through the longer-at-equal-rank
        // rule, never by out-ranking a differently-forked proven chain.
        assert_eq!(chain_rank(&chain), (1, 0));
        assert_eq!(chain_rank(std::slice::from_ref(&hop1)), (1, 0));
        let m = merge_ownership_chains(&scope, &tid, g.id_a, &[hop1], &chain);
        assert_eq!(m, chain, "prefix extension still wins at equal rank");
    }

    /// A solo former owner must not outrank a proven chain by splicing sybil
    /// v2 hops BEFORE a proven hop (`A -> S1 (v2) -> A (v2) -> B (v3)`).
    /// Proven-signer credit counts only over the contiguous proven prefix, so
    /// this chain ranks `(0, distinct signers)` and loses to honest
    /// `A -> B (v3)` at `(1, 0)`.
    #[test]
    fn sybil_hops_before_a_proven_hop_earn_no_proven_rank() {
        use crate::identity::AgentKeypair;
        let g = proven_group();
        let scope = g.scope;
        let tid = TaskId::new("t", &g.id_a, 1);

        let sybil = AgentKeypair::generate().unwrap();
        let sybil_signing = SigningContext::from_keypair(&sybil);
        let sybil_id = sybil.agent_id();

        // Honest settled transfer: A -> B, proven.
        let honest = vec![sign_ownership_transfer(
            &g.signing_a,
            &scope,
            &tid,
            1,
            [0u8; 32],
            g.id_a,
            g.id_b,
            1_000,
            Some(g.proof.clone()),
        )
        .unwrap()];

        // Attack: A -> S1 (v2), S1 -> A (v2), A -> B (v3 proven tail).
        let h1 = sign_ownership_transfer(
            &g.signing_a,
            &scope,
            &tid,
            1,
            [0u8; 32],
            g.id_a,
            sybil_id,
            900,
            None,
        )
        .unwrap();
        let h2 = sign_ownership_transfer(
            &sybil_signing,
            &scope,
            &tid,
            2,
            transfer_link_hash(&scope, &tid, &h1),
            sybil_id,
            g.id_a,
            950,
            None,
        )
        .unwrap();
        let h3 = sign_ownership_transfer(
            &g.signing_a,
            &scope,
            &tid,
            3,
            transfer_link_hash(&scope, &tid, &h2),
            g.id_a,
            g.id_b,
            1_100,
            Some(g.proof.clone()),
        )
        .unwrap();
        let attack = vec![h1, h2, h3];

        assert!(validate_ownership_chain(&scope, &tid, g.id_a, &attack).is_some());
        assert_eq!(chain_rank(&attack), (0, 2));
        assert_eq!(chain_rank(&honest), (1, 0));
        let m1 = merge_ownership_chains(&scope, &tid, g.id_a, &honest, &attack);
        let m2 = merge_ownership_chains(&scope, &tid, g.id_a, &attack, &honest);
        assert_eq!(m1, honest, "a proven chain must beat any sybil splice");
        assert_eq!(m1, m2, "merge must stay commutative");
    }

    /// An `Unknown` role or state on ANY roster seat (`serde(other,
    /// skip_serializing)`) must fail verification: a merged chain holding one
    /// could never be re-encoded by the JSON sidecar or the bincode ownership
    /// frame, bricking persistence.
    #[test]
    fn unknown_role_or_state_in_proof_roster_is_rejected() {
        use crate::groups::{GroupMemberState, GroupRole};
        let g = proven_group();
        for (role, state) in [
            (GroupRole::Unknown, GroupMemberState::Active),
            (GroupRole::Member, GroupMemberState::Unknown),
        ] {
            let mut tainted = g.proof.clone();
            tainted.roster.insert(
                "ff".repeat(32),
                ProofRosterEntry {
                    role,
                    state,
                    treekem_key_package_hash: None,
                    certificate_digest: None,
                },
            );
            assert!(!verify_transfer_membership_proof(
                &g.scope, &tainted, &g.id_a, &g.id_b
            ));
        }
    }
}
