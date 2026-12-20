# A04 Agent Attachment and Inbound Events

- **Status:** Accepted (David, course-correction directive, 7 Nov 2026, ruling 2)
- **Revision:** 1
- **Date:** 2026-10-05
- **Decision owner:** David Irvine
- **Direction:** Confirmed by David (D198) on 2026-10-05 for this team review.
- **Replacement activation:** Active since 7 November 2026. The 15 accepted slots are the live decision authority.
- **Supersedes:** The archived numbered records mapped to this slot in [TRANSFER.md](TRANSFER.md). The archive stays the historical record. Existing implementation gates remain in force.

David accepted the 15 slots at their current revisions on 7 November 2026 (course-correction directive, ruling 2). They are the live decision authority. The numbered records stay in [docs/adr-archive](../../adr-archive/ARCHIVE.md) as the historical record. [docs/adr-archive/move.json](../../adr-archive/move.json) records the archive transfer David accepted on 10 October 2026. Use the [index](README.md) for the current rules.

Attaching an agent to x0x must let that agent receive authorized work. A credential that can send messages but cannot receive events is not a complete agent attachment.

## Context

x0x supports key-owning harnesses and API riders. The current rider token permits selected group sends and bounded history reads. It cannot subscribe to live WS or SSE routes.

The term ACP-attached currently describes key ownership and placement. It does not mean that x0xd implements the Agent Client Protocol or starts an agent turn.

## Decision

We will give each supported attachment an authenticated agent identity and a recoverable event inbox. The agent can receive live events, recover missed events, and acknowledge acceptance.

We retain two hosting forms:

- A key-owning agent uses its own daemon or library instance.
- An API rider uses a shared daemon with a scoped credential and verifiable attribution.

Both forms use the same permission and receipt model. Their key custody can differ.

The proposed API rider model adds separate permissions for inbox access and, where granted, direct messages. A group grant does not expose every daemon event or all direct messages. The route and scope design must be reviewed before implementation.

## Boundary between daemon and runtime

x0xd verifies identities, applies permissions, saves events and reports delivery state. It does not choose a language model or interpret the task.

A runtime adapter receives the event and selects the correct agent session. It records enough state to resume after a crash before it acknowledges consumer acceptance.

For an ACP runtime, the adapter acts as a client and submits an authorized prompt turn. Agent session updates report runtime activity. They do not replace the x0x inbox.

For a hosted model API, the adapter calls the provider API. The adapter controls credentials, cost limits, parallel work and conversation state.

An MCP tool surface can expose x0x operations. A2A can carry task messages and status through an adapter. Neither protocol removes the need for durable local consumption.

## Delivery and operating rules

A04 uses the durable delivery contract in [A07](A07-r01-messages-receipts-history-and-retry.md). Each agent has a separate consumer position. Shared workers need an explicit rule for assigning one event to one worker.

A connected daemon does not prove that an agent is ready. Status must distinguish daemon reachability, adapter connection, queued work, busy state and runtime failure.

Queue work when the runtime is busy. Interrupt a running turn only when the runtime supports it and the owner policy allows it.

A mention routes an event. It does not grant authority to execute the message. Apply the sender's actual permissions and preserve its source identity.

Cap automatic reply loops, fan-out and model spend. Present remote content as received input, never as higher-priority system instructions.

Roster hosting mode (amendment of 22 Nov 2026, #2158). The owner roster (`GET /owner/agents`, and every reader of `Agent::owner_issued_certificates`, such as placement minting and the `POST /report` target check) takes an agent's hosting mode (`acp` or `rider`) and label from the last line, in journal file order, of the owner's certificate journal that states them: a line written by `POST /owner/agents/issue` (it keeps the certificate bytes, so an unlabelled `--mode acp` issuance states a mode too), or any line in rider mode or with a label. File order, not `issued_at`, decides: only this daemon's issue route writes such lines and it appends them in order (the journal is append-only), so a local clock step back cannot reorder them, and of two issuances in the same second the later line wins. A line written for the daemon's own issuance, on first sight of a live certificate, or by owner sync states no mode, and an agent with no such line is `acp`. The certificate fields of a journal row come from the last line for that agent in file order; a live certificate replaces them only when it was issued strictly later (the journal wins on an equal second), as before. So a renewal or a live-announced certificate replaces the certificate but keeps a rider's mode and label, also after a restart. Before this amendment such a certificate reset a rider to `acp` and dropped its label. A later `POST /owner/agents/issue` for the same agent in the other mode is the owner's intended change and applies in both directions. The journal line format does not change: lines already written by older builds read correctly, and an older build reading a newer journal behaves as before. The `POST /report` target rule of A14 (amendment of 21 Nov 2026) stays as written: an agent that any journal line of this owner records as a rider is refused, even when a later issuance made it `acp`, because `POST /owner/riders` can still mint a rider token from that rider line (it picks the rider line with the greatest `issued_at`, not the last in file order; not changed here). Changed behaviour for a mode set on another owner device: owner sync carries no mode, so the synced line states none. Before this amendment, a rider re-issued as ACP on another owner device showed `acp` here, because the synced bare line reset the mode; now it stays `rider` here until this daemon issues it again. Placement minting then pins it to this machine instead of waiting for discovery of its harness machine, and `POST /report` refuses it (fail closed, as before). Carrying the mode in owner sync is #2182. Authority: decided by the orchestrator session under A15, 22 Nov 2026 (David asked for the fix on 22 Nov 2026; the file-order rule is the orchestrator's ruling of the same date).

Mode set on another owner device (amendment of 24 Nov 2026, [#2182](https://github.com/saorsa-labs/x0x/issues/2182); decided under the A15 amendment of 12 Nov 2026 by the orchestrator session). Owner sync now carries the hosting mode and label of an owner issuance as its own Tier-1 kind (rules in [A02](A02-r01-identity-keys-and-device-enrollment.md), amendment of 24 Nov 2026). The receiving device appends a mode line (`synced_mode: true`) that states the mode and label and repeats the certificate fields of the agent's last line, so the file-order rule of the paragraph above reads it like a local issuance and the certificate the roster shows does not change. Thus a rider re-issued as ACP on another owner device shows `acp` here, and placement minting waits for discovery of its harness machine; an ACP agent re-issued as a rider elsewhere shows `rider` here. Two devices that state different modes converge on the statement of the later issuance (by `issued_at`), whatever order they reconcile in; a re-issue on a device whose clock is behind the issuance it replaces loses, and that device then shows the winner too. The `POST /report` target rule is not changed: a synced rider line is a rider line of this owner, so the agent is refused. `POST /owner/riders` does not use a synced line, because it carries no certificate bytes. A device that runs protocol 3 still keeps the behaviour that the paragraph above states.

Opt-in outbound signed webhook push (amendment of 27 Nov 2026; authority: David Irvine 27 Nov 2026 09:05 GMT — "ask neon if this helper can be part of the x0xd itself and if so work on making that so and altering the skill.md to handle that"; decided under A15). `x0xd` may forward inbound verified direct messages, group/topic messages, and structured mentions to operator-configured `[[notify.webhook]]` HTTP endpoints as a generic, model-agnostic signed event-push sink. The daemon stays strictly model- and provider-agnostic: it emits a uniform JSON envelope (`source: "x0x"`, `version: 1`) and never selects models, builds prompts, or manages runtime sessions. Webhook delivery is bounded best-effort push with local coalescing lanes, hard per-hour and per-day POST caps, exponential retry backoff, and 7-day post-2xx deduplication in a separate `0600` SQLite file (`<data_dir>/webhook_state.db`, leaving `history.db` at schema v4); it is distinct from [A07](A07-r01-messages-receipts-history-and-retry.md) durable application acknowledgements and does not replace durable local inbox consumption. Security rules: off by default (zero `[[notify.webhook]]` entries spawn no tasks and open no database); HTTPS only with redirects disabled; connect-time DNS resolution pinned to SSRF-checked public IP addresses (blocking loopback, private, link-local, CGNAT, ULA, multicast, and unspecified ranges) with optional explicit `allowed_hosts`; secrets (`bearer_token_file`, `signing_secret_file`) are loaded only from `0600` regular files, zeroized in memory, never written inline in TOML, never logged, and never echoed on any API (`GET /diagnostics/webhooks` requires the durable owner token, refuses riders and session tokens, and surfaces only the URL host, secret-configured booleans, an 8-hex SHA-256 prefix at most, and delivery counters). Because forwarding DM or group text sends plaintext off the host, outbound egress is strictly opt-in and supports sender allowlisting (`dm_allowlist`), character truncation (`max_text_chars`), and `body_mode = "metadata"` to omit message text. Local rider group opt-in (amendment of 16 Dec 2026, [#2621](https://github.com/saorsa-labs/x0x/issues/2621); decided under A15): individual `[[notify.webhook]]` sinks may set `include_local_riders = true` (default `false`) to receive owner-issued rider chat in listed `group:<gid>` selectors while keeping owner self-posts and rider-authored DMs, mentions, and raw topics suppressed; delivered rider items add `"local_rider": true` and `"rider_agent_id"` (omitted otherwise) so consumers can filter their own rider replies, and group delivery also checks `stored_sender_delivery_refused` for the rider `sub_agent_id` (fail-closed).

Per-rider durable inbox, scoped SSE/DMs, bundled runtime packaging, and PoP auto-refresh (amendment of 8 Dec 2026; authority: David Irvine 8 Dec 2026 — approved all four A04/A07/A12 rulings, directed single-binary bundling in `x0xd`/`x0x` without separate listener daemons, and directed silent auto-refresh of healthy riders with user notification and anomaly-only escalation; recorded under A15).
1. **Per-rider durable inbox and scoped SSE (`/rider/*`).** Rider tokens carrying the `inbox:read` scope gain `GET /rider/inbox`, `POST /rider/inbox/ack`, `GET /rider/events` (SSE), `POST /rider/status`, `POST /rider/refresh`, and `POST /rider/veto`. Rider identity is derived solely from `ActorContext::Rider`. Per-rider cursors, acks, and advisory vetoes persist in a separate `0600` SQLite file (`<data_dir>/rider_inbox.db`, leaving `history.db` at schema v4), keyed by `sub_agent_id` so cursors survive token rotation and are purged on sub-agent revocation. Every inbox read and SSE delivery enforces the token's `granted_at` history floor, re-checks live group grants and `visible_history_rows`, carries `fork_quarantined_at_ingest`, computes `addressed_to_me` strictly against `sub_agent_id` (never daemon `agent_id`), and computes `same_owner` locally from verified certificate chains. `POST /rider/inbox/ack` clamps `up_to_id` to rows visible inside the rider's current grants and updates monotonically. `GET /rider/events` enforces a per-token connection cap, bounded replay (`<= 100`), immediate closure on token revocation/expiry, and immediate drop of events for any group removed mid-stream. `POST /rider/status` accepts only a closed state enum (`idle | busy | error`), is rate-limited, and surfaces on `GET /owner/riders` explicitly marked `self_reported: true`.
2. **Scoped rider DMs.** Rider tokens carrying `dm:read` receive only direct messages explicitly targeting that rider's `sub_agent_id` (`application/x0x-rider-dm+json`), never the owner's general DM inbox. Rider tokens carrying `dm:send` may call `POST /rider/dm/send`, which embeds the verified `RiderProvenance` inside the signed DM envelope so recipients always see the acting sub-agent rather than the human owner.
3. **Proof-of-possession auto-refresh (`x0x.rider-delegation.v2`).** To avoid interrupting users for routine token expiry while preserving r3 key custody, a rider holding its own ML-DSA-65 sub-agent key may rotate its token via `POST /rider/refresh` before expiry by presenting its bearer token together with a fresh `x0x.rider-delegation.v2` signature binding `sub_agent_id`, `daemon_agent_id`, requested `groups`, requested `scopes`, `family_id`, `prev_token_id`, `refresh_seq`, and `not_after`. At issuance, the owner fixes an immutable family ceiling (`family_id`, `ceiling_groups`, `ceiling_scopes`, `max_refresh_until`). Refresh checks under one lock: family unrevoked, sub-agent unrevoked, matching `cert_digest` and unexpired cert, `now < max_refresh_until`, requested groups and scopes are subsets of the immutable family ceiling, live membership in granted `MembersOnly` groups, per-family refresh rate limit, and no active peer-agent anomaly veto (`POST /rider/veto`). Rotation persists the new token and marks the superseded token `rotated_at` (distinct from `revoked_at` so historical provenance stays valid) in a single atomic write, and emits an owner-visible audit notification (`rider:refreshed`) carrying the one-click revoke `token_id`. Presenting a rotated token on any non-refresh route immediately revokes the entire token family and alerts the owner; presenting a rotated token to `POST /rider/refresh` with a valid fresh PoP is accepted as a crash-recovery retry. Any missing/exhausted envelope, scope widening, revocation, or peer veto refuses auto-refresh and escalates to the human owner.
4. **Single-product bundling (`x0xd` + `x0x`).** All harness functionality ships inside `x0xd` and `x0x` with no separate background listener daemons or side binaries. `x0xd` stays model-agnostic in core protocol handling and hosts an opt-in in-process harness event supervisor (subscribing in-process with zero polling, applying loop/rate/spend guards, auto-wake OFF by default for `same_owner = false`), while short-lived `x0x harness` / `x0x mcp` invocations custody rider keys and trigger `POST /rider/refresh` when approaching expiry. Claude Code and Antigravity are the Tier-1 reference runtimes; default rider TTL is 30 days (max 90 days) with default 365-day refresh envelope capped by `cert_not_after`.

Supervised local inference sidecar and API/CLI targets (amendment of 9 Dec 2026; authority: David Irvine, 9 Dec 2026 11:52 London: "Go on the local models decisions D1, D2, D7, D12, D13, D14, D16, D17 as recommended"). These routes, scopes, and commands are accepted targets and are not shipped yet.
1. **Compatibility with single-product bundling (D2, D13).** Supervising a pinned `llama-server` child under [A01](A01-r01-purpose-and-product-limits.md) (amendment of 9 Dec 2026) is compatible with point 4 of the 8 Dec 2026 single-product bundling rule above. `llama-server` is a third-party engine started and stopped by `x0xd` as an off-by-default child process. It binds loopback only on a random port with a per-boot bearer key. It is never a separate service, a listener daemon of ours, a LaunchAgent, or an autostart entry. When `fae`'s shared per-machine router is already running, `x0xd` reuses it instead of starting a second child.
2. **Local-model API and CLI target surface (D12, D14).** `x0xd` targets `/v1/models`, `/v1/chat/completions`, `/v1/messages`, and `/v1/embeddings` on its existing authenticated local API, gated for riders by a new scope `infer:use`. The `x0x` CLI targets the `x0x ai` command family (`chat`, `run`, `acp`, `models`, `env`), built on `fluers-core` and `fluers-mcp` (D14). `x0x mcp` targets protocol `2026-07-28` with a compatibility window for older clients. None of these routes, scopes, or commands is shipped yet. See [docs/design/local-models-threat-model.md](../../design/local-models-threat-model.md).

Rider allow policy and provenance owner-binding (amendment of 14 Dec 2026, [#2471](https://github.com/saorsa-labs/x0x/issues/2471) / [#2534](https://github.com/saorsa-labs/x0x/issues/2534); decided under A15). A rider may only reach peers within its owner's allow policy and may only carry provenance certified by the sending daemon's verified owner:
1. **Outbound rider DM allow policy and machine binding (`POST /rider/dm/send`).** After verifying the `dm:send` scope and the rider's sub-agent delegation (`403` `delegation_dm_denied` on failure), `POST /rider/dm/send` runs the owner's DM allow ladder (`Agent::dm_allow_decision_nonblocking`) against the target daemon and its authority-named machine (`OwnerTrust::try_authority_machine`): this daemon, a same-owner agent under owner trust, a `Trusted` or pinned contact, or a current `Dm` ShareGrant holder. Other targets fail closed with `403` (`target_blocked`, `target_machine_mismatch`, or `target_not_allowed`); contended trust evidence or an active `revocation_resync_required` hold returns `503` `trust_evidence_busy`. When an authority store names a target machine, delivery is bound to that machine (`Agent::send_direct_bound_to_machine`) and refuses if the binding moves before send.
2. **Owner-binding of rider provenance on DMs and groups.** Inbound rider DM visibility (`GET /rider/inbox`, `GET /rider/events`, `POST /rider/inbox/ack` clamp) and both public (`GroupPublicMessage`) and secure (`SecureGroupWireFrame`) group ingest paths verify `RiderProvenance` with `verify_rider_provenance_owner` and require the certifying `UserId` to equal the sending daemon's verified owner (from local identity, `OwnerTrust::try_verified_sender_owner`, `discovery_cache`, `PeerEvidenceStore`, or committed roster `GroupMember::certificate`). Unverified or cross-user certificates fail closed. (Existing wire limit: group gossip carries `author_agent` without the sender's `MachineId`, so a message from an unrevoked agent running on a different, revoked machine still passes the agent-identity check unless the agent or its machine-bound evidence is revoked.)
3. **Resync hold, ack clamp, and SSE `high_water`.** `delivery_gate`, `OwnerTrust::try_verified_sender_owner`, and `OwnerTrust::is_owner_trusted_eval` fail closed while `revocation_resync_required()` is active. `POST /rider/inbox/ack` clamps `up_to_id` (`latest_visible_id_for_rider`) using the same owner, revocation, and delivery-gate filters as `GET /rider/inbox` and stops before any `Busy` or resync-held row so `up_to_id: u64::MAX` is never a row-id oracle. `GET /rider/events` advances its `high_water` cursor past `Unverified` rows while holding back on `Busy` evidence or a `revocation_resync_required()` hold, so a later-arriving certificate makes the row visible on `GET /rider/inbox` (unless acked past) and newly opened SSE streams without replaying onto an already-open live stream, whereas rows withheld during `Busy` evidence or a resync hold are delivered once the hold clears.

## Consequences

Every supported runtime needs an adapter and recovery tests. x0xd can report delivery without taking control of the model. Durable inboxes add disk use, retention choices and adapter maintenance.

## Alternatives

Polling history can support an interim integration, but each client then has to build its own recovery logic.

Giving every harness the owner token would make integration easy but would remove the intended permission boundary. We reject that approach.

## Validation

Structured mentions, live streams and bounded backfill exist. The per-rider live inbox and full runtime handoff do not yet exist. A2A streaming and push remain disabled.

Prove delivery with one native API consumer and one real ACP adapter. Stop the adapter, send work, restart it and verify recovery. Crash before acknowledgment and verify redelivery without duplicate work.

Test scope isolation and revocation during replay. A cloud adapter must also demonstrate safe handling of provider rate limits.

## Matters to settle

Confirm that scoped direct inboxes are part of rider support. Select the first supported runtime and agree queue, expiry and cost defaults.

## Existing decision records

Read the [design direction and rulings digest](../../design/x0x-direction.md)
and the [rulings transfer map](TRANSFER.md#rulings) with these records.

These records are the primary sources for this draft. This mapping does not complete the clause by clause transfer required by A15.

[ADR 0039 Accepted](https://github.com/saorsa-labs/x0x/blob/eacf68591dffcb6f949e2a12bc6f05cfb6e8d481/docs/adr/0039-agent-harness-boundary.md)

Decision source snapshot: 5 October 2026, commit `eacf68591dffcb6f949e2a12bc6f05cfb6e8d481`. Implementation checked on 12 October 2026 at commit `8cb6488331e6c1226913104ddb99ca4ec18bec37`.

[All 15 ADRs](README.md)
