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

/// Upper bound on roster entries one hop's membership proof may carry. Bounds
/// wire-frame size and verification cost; enforced at signing AND at
/// verification, so an oversized proof fails closed everywhere.
pub const MAX_PROOF_ROSTER_ENTRIES: usize = 128;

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
///    binds `commit.group_id` to the group that owns the list — so an admin of
///    some OTHER group cannot mint a roster containing sybils and replay it
///    here.
/// 2. `commit.verify_structure()` checks the ML-DSA-65 signature and the
///    state-hash consistency of the embedded [`crate::groups::GroupStateCommit`].
/// 3. The digest-only roster projection must re-derive `commit.roster_root`
///    (the root is covered by the signed state hash).
/// 4. `commit.committed_by` must be an `Active` `Owner`/`Admin` in the
///    embedded roster itself, and both `from_agent` and `to_agent` must be
///    `Active` members at that committed epoch.
///
/// No mutable current membership is consulted, so chain validity stays a pure
/// join-semilattice input and replicas converge across cold joins, restarts,
/// and membership churn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferMembershipProof {
    /// Full task-list topic string (`x0x.group.<group_id>.symphony.<list_id>`).
    pub topic: String,
    /// Signed group state commit at the membership epoch the hop was signed in.
    pub commit: crate::groups::GroupStateCommit,
    /// Digest-only roster projection re-deriving `commit.roster_root`.
    pub roster: std::collections::BTreeMap<String, crate::groups::RosterMemberSnapshot>,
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

/// BLAKE3 digest binding a [`TransferMembershipProof`] into a v3 hop's signed
/// bytes. Covers the topic and the commit's `state_hash` (which covers
/// `group_id`, `revision` and `roster_root`, and the roster through the root),
/// plus the commit's signer and signature so the exact signed commit instance
/// is pinned, not merely its state.
#[must_use]
pub fn transfer_membership_proof_digest(proof: &TransferMembershipProof) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(TRANSFER_MEMBERSHIP_PROOF_DOMAIN);
    update_len_prefixed(&mut h, proof.topic.as_bytes());
    update_len_prefixed(&mut h, proof.commit.state_hash.as_bytes());
    update_len_prefixed(&mut h, proof.commit.committed_by.as_bytes());
    update_len_prefixed(&mut h, proof.commit.signer_public_key.as_bytes());
    update_len_prefixed(&mut h, proof.commit.signature.as_bytes());
    *h.finalize().as_bytes()
}

/// Parse the `<group_id>` out of a group-scoped task-list topic
/// (`x0x.group.<group_id>.symphony.<list_id>`). Mirrors the server-side
/// parser: the group id is a single dot-free segment.
#[must_use]
fn group_id_of_task_topic(topic: &str) -> Option<&str> {
    let rest = topic.strip_prefix("x0x.group.")?;
    let (group_id, list_id) = rest.split_once(".symphony.")?;
    if group_id.is_empty() || list_id.is_empty() || group_id.contains('.') {
        return None;
    }
    Some(group_id)
}

/// Verify a [`TransferMembershipProof`] for one hop. Pure function of its
/// arguments — see the type-level docs for the exact checks. Never panics.
#[must_use]
pub fn verify_transfer_membership_proof(
    scope: &TaskListId,
    proof: &TransferMembershipProof,
    from_agent: &AgentId,
    to_agent: &AgentId,
) -> bool {
    use crate::groups::{GroupMemberState, GroupRole};
    if proof.roster.len() > MAX_PROOF_ROSTER_ENTRIES {
        return false;
    }
    if TaskListId::from_topic(&proof.topic) != *scope {
        return false;
    }
    let Some(group_id) = group_id_of_task_topic(&proof.topic) else {
        return false;
    };
    if group_id != proof.commit.group_id {
        return false;
    }
    if proof.commit.verify_structure().is_err() {
        return false;
    }
    if crate::groups::roster_root_of_projection(&proof.roster) != proof.commit.roster_root {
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

fn proven_hop_count(chain: &[TaskOwnershipTransfer]) -> usize {
    chain
        .iter()
        .filter(|tr| tr.membership_proof.is_some())
        .count()
}

/// Deterministic chain strength used by merge and by the pending-candidate
/// eviction in `TaskList`: membership-proven hops first (a sybil key that was
/// never an admitted group member cannot appear in a proven hop), then
/// distinct signers. Pure function of the chain contents.
#[must_use]
pub(crate) fn chain_rank(chain: &[TaskOwnershipTransfer]) -> (usize, usize) {
    (proven_hop_count(chain), distinct_signer_count(chain))
}

/// Deterministically merge two ownership transfer chains into a convergent
/// join-semilattice:
///
/// 1. Both inputs are validated purely cryptographically via
///    [`validate_ownership_chain`] (no dependence on local state or mutable
///    current roster), guaranteeing commutativity, associativity, idempotency,
///    and full convergence across cold joins, restarts, and membership churn.
/// 2. Higher membership-proven hop count strictly wins (issue #2300): a v3 hop
///    carries a signed group-epoch membership proof binding BOTH `from_agent`
///    and `to_agent` to `Active` seats at a committed epoch, so an offline
///    sybil key (`A -> S1 -> S2 -> X`) can never appear in a proven hop — a
///    settled proven chain cannot be outranked by any unproven sybil fork,
///    however many throwaway signers it grinds.
/// 3. At equal proven-hop count, higher distinct-signer count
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

    use crate::groups::{GroupMemberState, GroupRole, GroupStateCommit, RosterMemberSnapshot};

    const GROUP_ID: &str = "deadbeef";

    fn group_topic() -> String {
        format!("x0x.group.{GROUP_ID}.symphony.board")
    }

    fn group_scope() -> TaskListId {
        TaskListId::from_topic(&group_topic())
    }

    fn active_snapshot(role: GroupRole) -> RosterMemberSnapshot {
        RosterMemberSnapshot {
            role,
            state: GroupMemberState::Active,
            treekem_key_package_hash: None,
            certificate_digest: None,
            certificate: None,
        }
    }

    fn proof_for(
        topic: &str,
        group_id: &str,
        committer: &AgentKeypair,
        members: &[(AgentId, GroupRole)],
    ) -> TransferMembershipProof {
        let mut roster = BTreeMap::new();
        for (aid, role) in members {
            roster.insert(hex::encode(aid.as_bytes()), active_snapshot(*role));
        }
        let root = crate::groups::roster_root_of_projection(&roster);
        let commit = GroupStateCommit::sign(
            group_id.to_string(),
            1,
            None,
            root,
            "policy".to_string(),
            "meta".to_string(),
            None,
            false,
            1_000,
            committer,
        )
        .unwrap();
        TransferMembershipProof {
            topic: topic.to_string(),
            commit,
            roster,
        }
    }

    struct ProvenGroup {
        signing_a: SigningContext,
        id_a: AgentId,
        signing_b: SigningContext,
        id_b: AgentId,
        proof: TransferMembershipProof,
    }

    fn proven_group() -> ProvenGroup {
        let kp_a = AgentKeypair::generate().unwrap();
        let kp_b = AgentKeypair::generate().unwrap();
        let (id_a, id_b) = (kp_a.agent_id(), kp_b.agent_id());
        let proof = proof_for(
            &group_topic(),
            GROUP_ID,
            &kp_a,
            &[(id_a, GroupRole::Owner), (id_b, GroupRole::Member)],
        );
        ProvenGroup {
            signing_a: SigningContext::from_keypair(&kp_a),
            id_a,
            signing_b: SigningContext::from_keypair(&kp_b),
            id_b,
            proof,
        }
    }

    #[test]
    fn proven_hop_signs_v3_and_validates() {
        let g = proven_group();
        let scope = group_scope();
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
        let scope = group_scope();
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
        let scope = group_scope();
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
        let scope = group_scope();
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
    fn proof_committer_must_be_active_admin_in_its_own_roster() {
        let kp_a = AgentKeypair::generate().unwrap();
        let kp_b = AgentKeypair::generate().unwrap();
        let (id_a, id_b) = (kp_a.agent_id(), kp_b.agent_id());
        // Commit signed by a plain Member.
        let proof = proof_for(
            &group_topic(),
            GROUP_ID,
            &kp_b,
            &[(id_a, GroupRole::Owner), (id_b, GroupRole::Member)],
        );
        assert!(
            !verify_transfer_membership_proof(&group_scope(), &proof, &id_a, &id_b),
            "a non-admin committer must not anchor a membership proof"
        );
        // Commit signed by a key absent from the roster entirely.
        let outsider = AgentKeypair::generate().unwrap();
        let proof = proof_for(
            &group_topic(),
            GROUP_ID,
            &outsider,
            &[(id_a, GroupRole::Owner), (id_b, GroupRole::Member)],
        );
        assert!(!verify_transfer_membership_proof(
            &group_scope(),
            &proof,
            &id_a,
            &id_b
        ));
    }

    #[test]
    fn oversized_proof_roster_fails_closed() {
        let kp_a = AgentKeypair::generate().unwrap();
        let kp_b = AgentKeypair::generate().unwrap();
        let (id_a, id_b) = (kp_a.agent_id(), kp_b.agent_id());
        let mut proof = proof_for(
            &group_topic(),
            GROUP_ID,
            &kp_a,
            &[(id_a, GroupRole::Owner), (id_b, GroupRole::Member)],
        );
        for i in 0..=MAX_PROOF_ROSTER_ENTRIES {
            proof
                .roster
                .insert(format!("{i:064x}"), active_snapshot(GroupRole::Member));
        }
        assert!(
            !verify_transfer_membership_proof(&group_scope(), &proof, &id_a, &id_b),
            "an oversized roster must fail before any crypto runs"
        );
    }

    #[test]
    fn mixed_chain_v2_extension_of_a_proven_prefix_validates() {
        let g = proven_group();
        let scope = group_scope();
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
        let chain = vec![hop1, back];
        assert!(
            validate_ownership_chain(&scope, &tid, g.id_a, &chain).is_some(),
            "a v2 hop may extend a proven prefix (member without group state)"
        );
        assert_eq!(chain_rank(&chain), (1, 2));
    }
}
