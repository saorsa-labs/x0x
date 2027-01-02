# Architecture Decision Records

## The live authority: the accepted 15 ADR set

David accepted A01 through A15 at their current revisions on 7 November 2026
(course-correction directive, ruling 2). **The [15 accepted slots](consolidated/README.md)
are the live decision authority.** Read them first. [A15](consolidated/A15-r01-compatibility-validation-and-decision-rules.md)
carries the decision rules: the 15-record limit, the writing target, and the
repository and release governance rules retained from archived ADR 0087.

David's 19 Oct 2026 ruling stays in force: **do not add ADR files**, including
numbered records, transient `T-*.md` records and folded overlays. Keep the
pack at 15. Put rationale in the PR body and existing docs or code doc
comments. A wire-format or public-API change carries a `FOR ENGINEER:` line in the PR body that states the change; under A15 (amendment of 12 Nov 2026) it needs no separate ruling. An approved
additive API needs no new ADR. See the
[current authoring rule](transient/README.md) and the
[style guide](../documentation-style.md).

## The historical archive

The numbered records (ADR 0001–0116) are the historical archive. Each
`docs/adr/NNNN-*.md` path is a link; the bytes live in
[docs/adr-archive](../adr-archive/ARCHIVE.md), unchanged, with the path, link
and sha256 recorded in `move.json`. The [transfer map](consolidated/TRANSFER.md)
assigns every archived record and ruling to its slot. Where a slot is silent
on a detail an archived accepted record settles, that archived record still
answers it. Accepted archive bytes stay immutable; `scripts/adr-governance.py`
enforces that.

The old index and its status overlay (rulings 2026-09-28..30, errata, and the
per-record status tags) were retired on 7 November 2026 and archived as
[legacy-index-and-status-overlay.md](../adr-archive/legacy-index-and-status-overlay.md).
Its parks, freezes and holds reached the slots through the rulings digest and
the transfer map; the slots now carry that status. The
[rulings digest](../design/x0x-direction.md) remains the reference for
D01–D200 and E-D1–E-D17.

## Transient records

The 17 Accepted transient records were folded into their target slots on
7 November 2026 and archived in
[docs/adr-archive/transient](../adr-archive/ARCHIVE.md). Six records stay
Proposed as open proposals; the [transient index](transient/README.md) lists
them with their target slots.

## Capability registry

This table is the live allocation table for capability bits. Allocate the next bit here.

**ADR 0093 capability registry** (the canonical allocation table since ADR 0089, accepted 2026-09-30, amended 0093's allocation procedure; ADR 0093 itself is immutable):

| Bit | Name | Meaning | Allocated by |
| --- | --- | --- | --- |
| 0 | `share_grant_v1` | Understands and validates the ShareGrant v1 typed DM | ADR 0093 |
| 1 | `predecessor_offer_v1` | Understands the predecessor/requester offer route and its application handling | ADR 0093 |
| 2 | `peer_evidence_v1` | Accepts `EvidenceV1` (stream protocol 0x06) evidence Hello/Lookup streams | ADR 0089 (accepted 2026-09-30; advertised since the S5 slice) |
| 3 | `file_control_ack_v1` | Sends and expects `file-control-ack` for file offer, accept, and reject | Accepted transient [T-file-control-ack](./transient/T-file-control-ack.md), slot A10, 2026-10-12 |
| 4 | `eviction_handoff_v1` | Understands typed authenticated `EvictionHandoffV1` revocation-eviction hand-off evidence | ADR 0110 §4 (accepted 2026-10-20) |
| 5 | `crypto_exclusion_v1` | Verifies and applies `CryptoExclusionV1` for an already-Removed target | ADR 0110 §4 (accepted 2026-10-20) |
| 6 | `certificate_rebind_v1` | Verifies and applies `CertificateRebindV1` seat rebinding commits | ADR 0110 §4a (accepted 2026-10-20) |
| 7 | `owner_recovery_v1` | Verifies and applies `OwnerRecoveryV1` commits | ADR 0110 §4b (accepted 2026-10-20) |
| 8 | `group_terminal_attest_v1` | Issues and verifies admin terminal attestations, answers `group_attest_request`, consumes re-seat authorisations | ADR 0109 §5 (accepted 2026-10-20) |
| 9 | `group_reseat_mandate_v1` | Verifies and applies promoted-admin `ReseatMandateV1` commits | ADR 0109 §3a (accepted 2026-10-20) |
| 10 | `gui_show_v1` | Understands remote GUI show typed direct messages | ADR 0083 slice 3 (lowest free bit on 2026-10-23) |
| 11 | `join_pending_notice_v1` | Serves and understands `JoinPendingNotice` on the join-result poll | ADR 0108 §8 (accepted 2026-10-05; wire half ruled by David 2026-10-25, D-ruling 05:14 GMT; next free bit in acceptance order) |
| 12 | `key_republish_v1` | Verifies and seats signed `MemberKeyRepublishV1` (`X0XKR1`) key republications on an Active seat | #1663 (David's ruling, 28 Oct 2026 02:25 GMT; lowest free bit) |
| 13 | `treekem_catchup_refusal_v1` | Sends and understands the typed `treekem_catchup_refusal` that answers a machine- or binding-revoked TreeKEM catch-up request ONLY — never sent on another lane: a machine- or binding-revoked control-blob fetch gets no answer at all (blob withheld, no frame; #1664) | #1657 (David's approval, 28 Oct 2026 02:08 GMT; bit ruled by the Engineer 29 Oct 2026 22:14 GMT; lane boundary ruled by the Engineer 31 Oct 2026 03:40 GMT — bit 13 is catch-up only, as on main since #1714, unreleased; a typed control-blob refusal would be a separate wire question; next free bit) |
| 14 | `share_grant_names_v1` | Understands the `x0x-sharegrant-v2\0` typed route: the v1 grant plus an owner-signed names section (grant-carried name defaults). Senders use the v2 envelope only toward a grantee whose verified advert sets this bit | ADR 0079 (accepted 2026-09-27; next free bit) |
| 15 | `grant_revocation_push_v1` | Accepts the single-record grant revocation push (`x0x-grant-revocation-push-v1`) and ingests it through the shared v3 revocation path; the sender needs POSITIVE evidence (push only to a current verified advert that has the bit) | #1003 (course-correction directive ruling 3e, 7 Nov 2026; design: archived ADR 0080 under slot A03; bit 15 per David's wire approval — bit 14 was concurrently claimed by PR #1826, which pushed first) |
| 16 | `join_request_outcome_v1` | Accepts the join-request outcome typed DM (`x0x-group-join-outcome-v1`) that an authority sends when its validation refuses a `JoinRequestCreated` offer; the sender needs POSITIVE evidence (send only to a current verified advert that has this bit); route-gated, advertised only when the typed route is registered | #1840 (David's ruling, 10 Nov 2026 08:10 GMT; next free bit) |
| 17 | `roster_only_ban_v1` | Accepts the roster-only `MemberBanned` of a TreeKEM group (the ban of a member with no ratchet leaf: no TreeKEM commit, no epoch change); an admin publishes one only while every other Active member's current verified advert sets this bit | #1540 (David's design approval of 21 Oct 2026 on #1508, item c; bit chosen 14 Nov 2026 by Claude under David's delegation of 10 Nov 2026; next free bit) |
| 18 | `caps_unicast_response_v1` | Takes a targeted capability answer as one direct frame (`x0x/caps/v1/unicast-response\0`) to the machine its targeted request names; the response topic stays the fallback | #504 (A06 amendment 14 Nov 2026, under David's 10 Nov delegation; bit 17 is claimed by open PR #1898) |
| 19 | `join_request_head_v1` | Reads the optional `head` (signed head commit, roster projection, public metadata) of a `stale` join-request outcome and signs the same request again over it; an authority puts a head on an outcome only for a requester whose current verified advert sets this bit; route-gated with bit 16 | #1840 (A08 amendment of 15 Nov 2026, Claude under David's 10 Nov delegation and A15; next free bit) |
| 20 | `data_read_v1` | Answers a grantee's read of a store it holds a `ShareCap::Data` grant for (`x0x-data-read-v1`) and takes the reply (`x0x-data-reply-v1`); a grantee sends a read only to an agent whose current verified advert sets this bit; route-gated | #1094 slice D1 (A03 amendment of 15 Nov 2026, Claude under David's 10 Nov delegation and A15; next free bit) |
| 21 | `data_write_v1` | Applies an `rw` grantee's write to a store it holds a `ShareCap::Data` grant for (`x0x-data-write-v1`) as the granted agent's own write; the reply uses `x0x-data-reply-v1`; a grantee sends a write only to an agent whose current verified advert sets this bit; route-gated | #1094 slice D2 (A03 amendment of 16 Nov 2026, Claude under David's 10 Nov delegation and A15; next free bit) |
| 22 | `removal_commit_binding_v1` | Verifies the commit-bound binding `treekem:epoch=<n>:commit=<blake3>` on an admin's TreeKEM `MemberRemoved` and `MemberBanned`; an admin seals that binding only while the target and every other Active or Pending member is ready: a current verified advert with this bit, or with no current advert a durable per-agent record that a verified advert once showed it | #2135 (David's ruling of 22 Nov 2026, bind the commit identity into the state hash; A09 amendment of 22 Nov 2026; next free bit) |
| 23 | `owner_recovery_v2` | Verifies and applies the `OwnerRecoveryV2` commit (`X0XORC2`): one TreeKEM commit that removes every leafed revoked admin's leaf and the held expired creator's leaf together; the promoted member authors it only while every survivor is ready (a current verified advert with this bit, or the sticky record of bit 22's rule) and otherwise holds, never falling back to V1 | #2139 (David's decision of 22 Nov 2026, fix with a saorsa-mls multi-remove and a new body version; A09 amendment of 23 Nov 2026; next free bit) |
| 24 | `crypto_exclusion_v2` | Verifies and applies the multi-target `CryptoExclusionV2` frame (`X0XCE2`): one TreeKEM commit that removes 2 to 16 already-Removed leaves together; a survivor whose current verified advert lacks this bit holds the batch, and single-target exclusions stay on bit 5 | #2196 (David's approval of 29 Nov 2026; A15 and A09 amendments of 29 Nov 2026) |
| 25 | `wire_v4_envelope` | Decodes and verifies V4 single-origin envelopes (`X0XV4E`) and terminal batch envelopes (`X0XV4B`); route-gated on both routes; not sent without a current verified advert that sets this bit | #2188 (A15 and A07 amendments of 29 Nov 2026, under David's 10 Nov delegation) |
| 26 | `negentropy_sync_v1` | Handles Negentropy range reconciliation sessions (`X0XNS1`); route-gated; not sent without a current verified advert that sets this bit | #2188 slice 6 (A15 amendment of 29 Nov 2026, under David's 10 Nov delegation) |
| 27 | `leaf_filter_lightpush_v1` | Handles the Leaf Filter (`X0XFLT`) and LightPush (`X0XLTP`) protocols; route-gated on both routes; not sent without a current verified advert that sets this bit | #2188 slice 6 (A15 amendment of 29 Nov 2026, under David's 10 Nov delegation) |
| 28 | `owner_rider_dm_v1` | Understands owner-to-rider direct messages (`x0x-owner-rider-dm-v1\0`) addressed to a local rider sub-agent; held as retryable while the recipient has no current verified advert | #2469 (merged in #2573, 15 Dec 2026) |
| 29 | `cert_disclosure_v1` | Understands the private per-peer certificate disclosure (`x0x-cert-disclosure-v1\0`); route-gated; held as retryable while the recipient has no current verified advert | #2477 (David's ruling of 21 Dec 2026) |
| 30 | `reserved` | Reserved: must not be allocated or advertised | — |
| 31 | `connect_request_v1` | Takes a contact request (`x0x-connect-request-v1\0`), which it never answers, and the signed accept of one (`x0x-connect-accept-v1\0`); route-gated on both routes; not sent without a current verified advert that sets this bit | v0.69.0 contact requests (A07 and A03 amendments of 26 Dec 2026, under David's 10 Nov delegation and A15; next free bit) |
| 32 | `typing_indicators_v1` | Takes ephemeral typing indicators (`x0x-typing-v1\0`) on a live direct connection; not sent without a current verified advert that sets this bit | #2879 (A07 amendment of 26 Dec 2026, Claude under David's 10 Nov delegation and A15) |
| 33 | `share_grant_supersedes_v1` | Understands the `x0x-sharegrant-v3\0` typed route: the v1 grant, the optional names section of bit 14, and an owner-signed `supersedes` link to the grant it renews; route-gated; a recipient without the bit gets the same grant as v1 or v2, without the link | XX-312 G3 (A03 amendment of 30 Dec 2026, approved by David on 30 Dec 2026) |
| 34 | `direct_durable_dm_v1` | Takes a durable `DmEnvelope` as one direct frame (`x0x-direct-durable-dm-v1\0`) and answers it with the post-commit v2 ACK; advertised only with durable history; sent only on a live connection to the machine whose current verified advert sets this bit, with the gossip inbox as the fallback | x0x efficiency plan P1.9 (A07 amendment of 1 Jan 2027) |
| 35 | `exec_long_lease_v1` | Holds an exec session for 30 s after a lease renewal; a client renews every 15 s only toward a server whose current verified advert sets this bit, and every 2 s otherwise | x0x efficiency plan P1.10 (A07 amendment of 1 Jan 2027) |
| 36–63 | unallocated | Must not be advertised until allocated | — |

A typed payload that needs bit 30 or higher is not sent to a recipient that has
no current verified advert (`CapabilityRegistry::without_advert` in `src/dm.rs`).
Bits 0 to 29 keep the rules they had in v0.68.0. A unit test compares this table
with the constants in `src/dm.rs`, so change both together.

## Checks

- `python3 scripts/check-adr-consolidation.py` — exactly 15 Accepted slots,
  no A16, no extra revision file; each slot's bytes must match the sha256
  recorded in `consolidated/index.json`, so a slot change needs a visible
  index update in the same PR (A15, amendment of 12 Nov 2026).
- `python3 scripts/check-adr-count.py` — the current count stays at 15;
  archive links must be recorded moves.
- `python3 scripts/adr-governance.py` — archived Accepted bytes and frozen
  evidence stay unchanged.

Tooling notes are in [TOOLING.md](TOOLING.md). New docs follow the
[style guide](../documentation-style.md).
