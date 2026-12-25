# ADR-0030 mechanics — Key implementation facts and validation matrix

> Extracted 2026-08-29 from the immutable [ADR 0030](../adr/0030-dm-durable-application-ack-v2.md) per the
> 2026-08-23 ADR audit. The ADR remains the complete decision record; the
> sections below are the grounding (branch-verified implementation facts) and the
> validation inventory relocated verbatim so this file is their maintained home — future updates
> belong here, not in the ADR.

Key implementation facts (verified on the branch, 2026-08-13):

- Envelope layout is unchanged between v1 and v2; only ACK semantics differ
  (`src/dm.rs:1586-1588`). `protocol_version` is already in the signed
  bytes and mirrored in the ADR-0021 attestation.
- Strict sends fail closed with a clean, typed error — not a black hole:
  missing/insufficient capability ⇒ `DmError::AckSemanticsUnavailable` ⇒
  REST **409 `recipient_ack_semantics_unavailable`**, after a targeted
  capability refresh attempt (`src/lib.rs:5252-5262`, routes/direct.rs).
- `DmCapabilities.max_protocol_version` already exists on v0.37.x cards
  and adverts; 0.37 peers advertise 1. The branch adds strict predicates,
  signed capability adverts on `x0x/caps/v1`, and a targeted refresh
  protocol.
- Receiver ordering under v2: per-logical-request lock → replay-cache
  binding check → durable-history lookup → **history commit awaited** →
  dispatch → ACK. Commit failure withholds the ACK and dispatches nothing
  (`InboxPipeline::handle_payload_durable_with_busy`). Until #2742 dispatch
  preceded the commit; `dm-over-gossip.md` has the stop-point table.
- Owner decision 2026-12-17 (#2733): durable v2 **never re-emits a
  committed DM live after restart** (`dm-over-gossip.md`). When the
  memory-only replay cache is cold, `DurableLogicalRequestLookup::Exact`
  repopulates `cache.complete_durable` and re-ACKs `Accepted` without
  re-dispatching; consumers recover via `/history`, `/direct/events?backfill=N`,
  `/ws/direct?backfill=N`, or the rider inbox, and DM frames carry optional
  `request_id` and `msg_id` for deduplication.

---

## Validation

Required before any slice merges; the full matrix before the 0.38 tag:

- new→new durable ACK: receiver history row committed before sender 200.
- new(strict)→0.37 peer: 409 `recipient_ack_semantics_unavailable`,
  bounded latency (no hang), after one forced refresh.
- new(explicit non-strict)→0.37 peer: delivered, `Ok` = level 2.
- 0.37→new: unchanged v1 delivery both message classes (DM + group).
- Restart + same `logical_id`/`request_id`: exactly one durable history
  row (`Exact` re-ACK), no live re-emit.
- Receiver stopped before the commit, then retry: exactly one live
  dispatch in total (#2742).
- v1 retry after a receiver restart, row present: `Accepted`, no second
  dispatch (#2742).
- Reused `logical_id` with different bytes: 409 `idempotency_conflict`.
- Consent bootstrap: stranger refused; Known + remove/re-add installs;
  outbox survives sender restart; obligation cleared only by
  frontier-matching v2 ACK.
- Wiring tests per ADR 0025 (dispatch-level, revert-guarded), not only
  unit tests — the F2 standard.
