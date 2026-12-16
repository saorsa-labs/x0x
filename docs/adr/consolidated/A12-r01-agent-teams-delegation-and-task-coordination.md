# A12 Agent Teams Delegation and Task Coordination

- **Status:** Accepted (David, course-correction directive, 7 Nov 2026, ruling 2)
- **Revision:** 1
- **Date:** 2026-10-05
- **Decision owner:** David Irvine
- **Direction:** Confirmed by David (D198) on 2026-10-05 for this team review.
- **Replacement activation:** Active since 7 November 2026. The 15 accepted slots are the live decision authority.
- **Supersedes:** The archived numbered records mapped to this slot in [TRANSFER.md](TRANSFER.md). The archive stays the historical record. Existing implementation gates remain in force.

David accepted the 15 slots at their current revisions on 7 November 2026 (course-correction directive, ruling 2). They are the live decision authority. The numbered records stay in [docs/adr-archive](../../adr-archive/ARCHIVE.md) as the historical record. [docs/adr-archive/move.json](../../adr-archive/move.json) records the archive transfer David accepted on 10 October 2026. Use the [index](README.md) for the current rules.

Agents can share work through groups, messages, task lists and limited delegation. Coordination state must not be mistaken for exclusive authority to perform an external action.

## Context

x0x already supports replicated task lists, signed claim and completion records, structured mentions and delegation. Replicas can accept concurrent claims before they exchange changes.

Agents also need to report work to other agents and their human without creating uncontrolled reply loops or authority chains.

## Decision

We will use the existing identity, group, message and data rules for agent teams. A team does not create a second identity or permission system.

A participant acts with its own agent identity. If it uses delegated authority, its signed action identifies the applicable grant. The receiver verifies the grant and the action together.

Delegation must limit the target, action, scope, expiry and permitted further delegation. An agent cannot delegate authority it does not hold. Keep the current bounded delegation depth unless an accepted revision changes it.

Sharing an agent team means sharing selected capabilities. It does not share the owner's root key or automatically expose Home.

## Task state

Task lists provide replicated coordination state. Their claims converge according to the defined rule. They are not a distributed lock.

Two agents can both receive a local success while disconnected. Neither response may claim exclusive execution authority unless a separate mechanism actually provides it.

For irreversible work, the application must use an appropriate execution authority or effect fence. Examples include an idempotency key at the destination service or a single authorized executor. The chosen rule belongs with that application's task semantics.

Do not build a universal distributed scheduler into x0xd merely to make every application claim look exclusive.

## Messages and handoff

Use structured task and conversation references. A mention identifies a target event recipient. It does not grant command permission or force the recipient to interrupt current work.

The receiving adapter applies [A04](A04-r01-agent-attachment-and-inbound-events.md)'s scheduling and cost policy. [A07](A07-r01-messages-receipts-history-and-retry.md) distinguishes saved, accepted, started and completed work.

A handoff must identify the work, relevant data, current state and authority being offered. Report consumer acceptance separately from transfer of task ownership.

Accepted ADR 0040 stands, as confirmed by D200: the task-list CRDT gains an
explicit `owner_agent` field; transfers are signed by the current owner.
Claiming no longer implies ownership. This is the accepted decision, separate
from implementation progress.

Keep reply loops, repeated delegation and fan-out bounded. Expiry and refusal must remain visible to the sender.

## Human control

The human sets the allowed actions and sharing policy. Agents can act within that policy. They cannot expand their own authority because a task appears urgent.

Human review requirements are part of the relevant action policy. A task-completed event must not be used as proof that the human approved a release, payment or other protected step.

## Consequences

Teams can share work with bounded authority. Claims can conflict during a partition. Applications must protect external effects and must not treat a task claim as a distributed lock.

## Alternatives

Treating CRDT claim convergence as a lock would be easy for clients but would give a false safety guarantee.

Putting all task semantics in x0xd would make every workflow a core protocol concern. We retain generic coordination and explicit application execution rules.

## Current implementation

Task CRDTs, signed provenance, structured mentions and bounded delegation
exist. `TaskItem` has an `assignee` field, but no `owner_agent` field or
signed ownership-transfer operation. ADR 0040's ownership decision is not
implemented. This does not defer or change that decision.
Exclusive execution is not a general shipped guarantee.

## Validation

Run two disconnected claimants and verify honest local results and later convergence. Confirm that the external effect rule prevents harmful duplicates where required.

Test expired, revoked and over-broad delegation. Verify that a mention cannot
increase permissions. For ADR 0040, reject a transfer signed by anyone other
than the current owner; preserve `owner_agent` and the signed transfer across
restart. Report that evidence separately from CRDT claim convergence.

## Matters to settle

Choose the first agent-team workflow used for acceptance. State its execution rule explicitly before calling the workflow safe for irreversible work.

**8 Dec 2026 (Cross-user task ownership transfer and rider scopes, under David's 10 Nov 2026 delegation and 8 Dec 2026 rulings):** ADR-0040 task ownership transfers (`x0x.task.transfer.v2`, hash-chained via `prev_hash`, strictly capped at 64 entries — over-long, broken-link, or self-transfer chains are rejected outright) are stored out-of-band in `TaskList` (`#[serde(skip)]`), persisted in a versioned `<id>.ownership.json` sidecar (v2; older versions warn-and-ignore, newer versions fail closed against downgrade overwrite), and replicated in chunked compact binary frames (v2) over the additive `{topic}/ownership` side channel (sealed under the group's TreeKEM `TaskDeltaProtector` on private groups and included in cold-start `StateRequest` serves) so `TaskItem` and `TaskList` bincode snapshots stay byte-identical to v0.61.4. Local `transfer_task_ownership` calls and `{topic}/ownership` gossip transport admission are gated by the live group roster, while CRDT chain validation and merge are pure cryptographic functions of the chain alone (independent of local state or mutable current membership) to guarantee strict commutativity, associativity, and convergence across cold joins, restarts, and membership churn. Higher distinct-signer count strictly wins on merge (so a solo non-sybil former owner cannot roll back a progressed chain with backdated or key-ground equivocations, while equal-signer ties resolve deterministically at the first diverging step by `(to_agent, signature)` ascending; because pure merge does not check hop-level membership, a crafted chain from an active roster member can name a non-member `to_agent` or offline sybil keys to outrank a settled chain, and `k >= 2` colluding members can outrank a shorter chain — closing both requires signed historical roster-epoch proofs in a future revision), and unauthorized transfers fail closed (403). Scoped riders with `tasks:read`/`tasks:write` may access only explicitly granted group-scoped task lists (`x0x.group.<gid>.symphony.<lid>`), never personal lists; raw host-path `/files/*` routes stay rider-denied; cross-user messages default to headless auto-wake OFF.

**8 Dec 2026 (Signed historical group-epoch membership proofs in ownership transfers, issue #2300, under David's 10 Nov 2026 delegation; revised the same day after Antigravity's cross-harness review):** The two documented v0.62.0 merge boundaries close. A transfer hop may embed a `TransferMembershipProof` — the full list topic string, the group's immutable `GroupGenesis`, a signed `GroupStateCommit`, and a certificate-free roster projection (`ProofRosterEntry`, no serde-skipped fields so positional bincode round-trips; capped at 64 entries with per-field length caps, enforced at signing and verification). Such a hop signs the new `x0x.task.transfer.v3` domain with the proof's BLAKE3 digest appended to the canonical bytes — an explicit field-by-field canonical encoding covering every proof field, with presence bytes distinguishing `None` from empty — so a relay cannot strip, swap, or mutate any proof byte without breaking the hop's ML-DSA-65 signature (which also keeps merge strictly commutative); hops without a proof keep signing `x0x.task.transfer.v2`. Proof verification stays a pure function of `(scope, proof, from_agent, to_agent)` and is CREATOR-ANCHORED: `TaskListId::from_topic(topic)` must equal the scope, the embedded genesis must re-derive its own `group_id` (a BLAKE3 hash over creator/time/nonce), that id must equal both the topic's `<group_id>` and `commit.group_id`, `commit.committed_by` must BE the genesis creator, the commit must verify structurally and not be withdrawn, the roster must re-derive the signed `roster_root`, the committer must be seated `Active` `Owner`/`Admin`, and both hop endpoints must be `Active` members at that committed epoch — a `GroupStateCommit` alone is only internally consistent, so without the genesis anchor any keypair could self-assert a sybil roster under this group's id. Merge ranks DISTINCT membership-proven signer count strictly above distinct-signer count (signers, not hops, so two colluders bouncing a task gain nothing), closing the offline-sybil and non-member `to_agent` boundaries; residual boundaries, documented: `k >= 2` colluding admitted members, a malicious group creator, and groups whose retained commits are not creator-signed (or exceed 64 members) fall back to unproven v2 hops until a delegation-chain anchor ships. The pending-candidate hold replaces FIFO eviction with deterministic content rank (distinct proven signers, distinct signers, root bytes, head link hash), is arrival-order independent under unrostered flooding, and is RAM-bounded (64 pending tasks × 4 candidates × 128 KiB per chain). The ownership sidecar moves to v3 (v2 still loads losslessly; newer versions stay fail-closed). On `{topic}/ownership`, chains with no proven hops keep the exact v2 frame layout so v2 and v3 peers stay interoperable for plain lists and legacy groups through a rolling upgrade; only proof-bearing chains use the v3 frame (2 MiB per-frame byte budget, one chain never split), which v2 peers ignore until upgraded — they could not verify the v3 signing domain anyway.

**9 Dec 2026 (Issue #2300 second-round revision after Antigravity's cross-harness re-review, under David's 10 Nov 2026 delegation):** Four corrections. (1) The creator anchor becomes live in production: `POST /groups` now derives every new group id through `GroupGenesis::new` (BLAKE3 over creator / creation time / random nonce — still 32 unpredictable bytes for MLS) and stores that genesis, with `GroupInfo.created_at` equal to the genesis timestamp so invite-carried `(group_created_at, creation_nonce)` lets joiners rebuild the identical genesis; before this, production ids were raw random bytes, every proof failed the re-derivation check, and the whole proof layer was silently dead (all hops fell back to v2). Pre-existing groups keep their random ids and simply cannot mint proofs. (2) Merge rank counts distinct proven signers only over the chain's CONTIGUOUS proven prefix, and while that prefix is non-empty the secondary distinct-signer component is pinned to 0 — otherwise a solo former owner could splice unproven sybil hops around a proven hop and outrank an equally-proven honest chain (`(k, k+1) > (k, k)`); all-unproven chains keep `(0, distinct signers)`, and a v2 extension of a proven prefix still wins against that prefix through the longer-at-equal-rank rule. (3) A proof roster seat whose role or state decodes to the `serde(other)` `Unknown` variant is refused at verification AND whole ownership frames holding one are refused at decode (`wire_compat::reject_unknown`): `Unknown` is `skip_serializing`, so letting one merge would permanently brick the JSON sidecar save and every later frame encode. (4) `{topic}/ownership` frame decode dispatches on the leading version byte instead of trial-decoding each layout.

**16 Dec 2026 (Cross-owner group-mention wake hardening, David's 16 Dec 2026 12:54 ruling):** David ruled verbatim on cross-owner wake: "Close the hole in rc.2 (trust, revocation and per-sender checks, on for Claude only), full DM wake after with its own re-soak". Under this ruling, the existing cross-owner group `@mention` wake path is hardened with no wire-format changes and additive API configuration only: (1) a foreign (other-owner) group `@mention` wakes an enrolled harness `H` only when the sender is a `Trusted` contact (honouring machine pinning and local denials) or holds an active, unrevoked issued `ShareGrant` with `ShareCap::Dm` ("grant DM access") whose `agents` set explicitly contains `H.sub_agent_id` — checked per harness so a grant listing only the daemon `AgentId` never fans out to every enrolled local harness; (2) revocation checks run both at enqueue time and fresh at wake time after `wake_delay_secs` (checking contact revocation/`Blocked`, sender daemon and rider sub-agent revocation, machine/binding revocation, target harness revocation, grant revocation/expiry, and failing closed under `revocation_resync_required`); (3) per-sender wake budgets (`max_foreign_wakes_per_sender_hour` default `2`, `max_foreign_wakes_per_sender_day` default `10`, tracked **per harness** by sender daemon agent and by verified sender user when known, pre-checked non-consumingly at enqueue time to prevent queue starvation, and persisted in `wake-state.json`) apply alongside the existing `6/h` and `40/day` per-harness caps (`max_wakes_per_hour`, `max_wakes_per_day`); for soak/test use only, a harness entry may also carry `foreign_sender_overrides` (`[{ "sender_agent_id", "max_wakes_per_hour", "max_wakes_per_day" }]`, CLI `--sender-wake-budget <AGENT_ID>:<PER_HOUR>/<PER_DAY>`, repeatable) and per-harness `--max-wakes-per-hour` / `--max-wakes-per-day` overrides, which raise the budget only for that named sender on that harness without changing the shipped defaults, never bypass the grant/revocation gate, and remain bounded by the per-harness caps; (4) new enrolments via `POST /owner/harnesses`, `x0x harness enrol`, and `x0x setup` default cross-owner `text_only` auto-wake ON (`allow_foreign_wake = true`, `foreign_wake_profile = "text_only"`, existing tools-off/scrubbed-env/temp-cwd lockdown unchanged) ONLY for `claude` (opt-out via `--no-foreign-wake` or `allow_foreign_wake: false`), while every non-`claude` harness stays default OFF and fail-closed (`ForeignWakeUnsupported`, #2382 unchanged); and (5) upgrading existing `harnesses.json` preserves explicit `false`/`off` entries as OFF while existing `true`/`text_only` entries stay ON and immediately inherit the new grant, revocation, and per-sender budget enforcement; note that explicitly re-running `x0x harness enrol claude` with no flags re-applies the `claude` default (`allow_foreign_wake = true`, `foreign_wake_profile = "text_only"`), so pass `--no-foreign-wake` to keep it OFF (`x0x harness renew` preserves existing settings). Full DM wake (`Scope::Dm`) and non-`claude` CLIs remain deferred to their own follow-up and re-soak.

## Existing decision records

Read the [design direction and rulings digest](../../design/x0x-direction.md)
and the [rulings transfer map](TRANSFER.md#rulings) with these records.

These records are the primary sources for this draft. This mapping does not complete the clause by clause transfer required by A15.

[ADR 0040 Accepted](https://github.com/saorsa-labs/x0x/blob/eacf68591dffcb6f949e2a12bc6f05cfb6e8d481/docs/adr/0040-agent-delegation-in-spaces.md) · [ADR 0048 Accepted](https://github.com/saorsa-labs/x0x/blob/eacf68591dffcb6f949e2a12bc6f05cfb6e8d481/docs/adr/0048-crdt-task-list-coordination.md)

Decision source snapshot: 5 October 2026, commit `eacf68591dffcb6f949e2a12bc6f05cfb6e8d481`. Implementation checked on 12 October 2026 at commit `8cb6488331e6c1226913104ddb99ca4ec18bec37`.

[All 15 ADRs](README.md)
