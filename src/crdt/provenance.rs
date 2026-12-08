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

/// Maximum length of an ownership transfer chain for a single task (bounds
/// memory and signature verification cost).
pub const MAX_OWNERSHIP_TRANSFERS: usize = 64;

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
    /// ML-DSA-65 signature over [`canonical_transfer_bytes`].
    pub signature: Vec<u8>,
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

/// Cryptographic link hash binding a successor [`TaskOwnershipTransfer`] to its
/// exact predecessor (`blake3(canonical_transfer_bytes || signature)`).
#[must_use]
pub fn transfer_link_hash(
    scope: &TaskListId,
    task_id: &TaskId,
    transfer: &TaskOwnershipTransfer,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&canonical_transfer_bytes(
        scope,
        task_id,
        transfer.seq,
        &transfer.prev_hash,
        &transfer.from_agent,
        &transfer.to_agent,
        transfer.transferred_at_ms,
    ));
    hasher.update(&transfer.signature);
    *hasher.finalize().as_bytes()
}

/// Sign a [`TaskOwnershipTransfer`] using the current owner's [`SigningContext`].
///
/// # Errors
///
/// Returns [`CrdtError::Gossip`] if `signing.agent_id` differs from
/// `from_agent` or ML-DSA signing fails.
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
) -> Result<TaskOwnershipTransfer> {
    if signing.agent_id != from_agent {
        return Err(CrdtError::Gossip(
            "only the current task owner can sign an ownership transfer".to_string(),
        ));
    }
    let bytes = canonical_transfer_bytes(
        scope,
        task_id,
        seq,
        &prev_hash,
        &from_agent,
        &to_agent,
        transferred_at_ms,
    );
    let sig = signing
        .sign(&bytes)
        .map_err(|e| CrdtError::Gossip(format!("task ownership transfer sign failed: {e}")))?;
    Ok(TaskOwnershipTransfer {
        seq,
        prev_hash,
        from_agent,
        to_agent,
        transferred_at_ms,
        signer_public_key: signing.public_key_bytes.clone(),
        signature: sig,
    })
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
    let Ok(pk) = MlDsaPublicKey::from_bytes(&transfer.signer_public_key) else {
        return false;
    };
    if AgentId::from_public_key(&pk) != transfer.from_agent {
        return false;
    }
    let Ok(sig) = MlDsaSignature::from_bytes(&transfer.signature) else {
        return false;
    };
    let bytes = canonical_transfer_bytes(
        scope,
        task_id,
        transfer.seq,
        &transfer.prev_hash,
        &transfer.from_agent,
        &transfer.to_agent,
        transfer.transferred_at_ms,
    );
    verify_with_ml_dsa(&pk, &bytes, &sig).is_ok()
}

/// Validate a contiguous, hash-chained ownership transfer chain starting from
/// `created_by`.
///
/// Fails closed (returns `None`) if the chain exceeds [`MAX_OWNERSHIP_TRANSFERS`],
/// contains a self-transfer (`from_agent == to_agent`), has non-contiguous `seq`
/// numbers, breaks `prev_hash` chaining, regresses in timestamp, names a
/// `to_agent` outside `authorized_roster` (when provided), or contains any
/// invalid ML-DSA-65 signature.
#[must_use]
pub fn validate_ownership_chain(
    scope: &TaskListId,
    task_id: &TaskId,
    created_by: AgentId,
    chain: &[TaskOwnershipTransfer],
    authorized_roster: Option<&std::collections::HashSet<AgentId>>,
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
            || authorized_roster.is_some_and(|r| !r.contains(&tr.to_agent))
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
    authorized_roster: Option<&std::collections::HashSet<AgentId>>,
) -> Option<Vec<TaskOwnershipTransfer>> {
    let first = chain.first()?;
    if authorized_roster.is_some_and(|r| !r.contains(&first.from_agent)) {
        return None;
    }
    validate_ownership_chain(scope, task_id, first.from_agent, chain, authorized_roster)
}

fn distinct_signer_count(chain: &[TaskOwnershipTransfer]) -> usize {
    let mut seen = std::collections::HashSet::with_capacity(chain.len());
    for tr in chain {
        seen.insert(tr.from_agent);
    }
    seen.len()
}

/// Deterministically merge two ownership transfer chains into a convergent
/// join-semilattice with finality against a solo equivocating former owner:
///
/// 1. `local` is validated purely cryptographically (without re-checking
///    `authorized_roster`), so membership churn (e.g. an intermediate owner `B`
///    leaving the group after `A -> B -> C` settled) never invalidates or rolls
///    back an already-accepted local chain.
/// 2. `remote` is validated cryptographically (rejecting over-long `> 64`,
///    broken `prev_hash`, self-transfer, or invalid signatures outright). When
///    `authorized_roster` is present, every hop in `remote` beyond the common
///    prefix with `local` must name a `to_agent` in `authorized_roster`,
///    blocking un-admitted sybil chains while allowing post-churn extensions of
///    already-accepted chains (`A -> B -> C -> D` after `B` left).
/// 3. Higher distinct-signer count (`HashSet<from_agent>.len()`) strictly wins:
///    once a recipient has signed an onward handoff (`A -> B -> C`, 2 distinct
///    signers), a solo former owner `A` (at most 1 distinct signer) cannot roll
///    back the chain by key-grinding or backdating `A -> X`. (Note: finality
///    holds against a solo former owner; `k >= 2` colluding roster members can
///    produce a competing `k`-signer chain.)
/// 4. At equal distinct-signer count, chains are ordered lexicographically by
///    `Reverse((to_agent, signature))` at each hop: prefix extensions always
///    win (`Some > None`), and true equivocations at earliest fork index `k`
///    resolve deterministically without timestamps or post-fork bounce length.
#[must_use]
pub fn merge_ownership_chains(
    scope: &TaskListId,
    task_id: &TaskId,
    created_by: AgentId,
    local: &[TaskOwnershipTransfer],
    remote: &[TaskOwnershipTransfer],
    authorized_roster: Option<&std::collections::HashSet<AgentId>>,
) -> Vec<TaskOwnershipTransfer> {
    let a = validate_ownership_chain(scope, task_id, created_by, local, None).unwrap_or_default();
    let b = match validate_ownership_chain(scope, task_id, created_by, remote, None) {
        Some(valid_b) => {
            if let Some(roster) = authorized_roster {
                let common_prefix = a
                    .iter()
                    .zip(valid_b.iter())
                    .take_while(|(ta, tb)| ta == tb)
                    .count();
                if valid_b[common_prefix..]
                    .iter()
                    .all(|tr| roster.contains(&tr.to_agent))
                {
                    valid_b
                } else {
                    Vec::new()
                }
            } else {
                valid_b
            }
        }
        None => Vec::new(),
    };
    if b.is_empty() {
        return a;
    }
    if a.is_empty() {
        return b;
    }
    match distinct_signer_count(&a).cmp(&distinct_signer_count(&b)) {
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
}
