# x0x API Reference

Complete REST and WebSocket reference for the `x0xd` daemon and the matching `x0x` CLI.

- Local CLI, `x0x mcp`, `x0x harness`, and `x0x_client::Client` (`Instance::Default` / `Instance::Named`) transport: per-instance `0600` Unix domain socket (`<data_dir>/api.sock`) on macOS/Linux, or owner-DACL named pipe (`\\.\pipe\x0x-api-<32 hex>`) on Windows. Requests over the local socket/pipe still require the bearer token as defence in depth and count as loopback for `/health` detail, `POST /agent/user-id`, and browser pairing.
- Loopback HTTP TCP listener (for browsers, scripts, and explicit `--api`): default `http://127.0.0.1:12700`, written to `<data_dir>/api.port`.
- Override from the CLI to use TCP explicitly with: `x0x --api 127.0.0.1:12700 ...` (never reads the local `api-token` file; pass `X0X_API_TOKEN`)
- Named instances use their own derived local socket/pipe (and `api.port`): `x0x --name alice ...`
- Override the daemon data directory from the CLI with: `x0x --data-dir /path/to/data ...` (global flag; takes precedence over `--name` for the data directory path, selects `api.sock`/pipe, `api.port`, and `api-token` ahead of the platform default without moving identity files under `X0X_HOME`, and takes precedence `--data-dir` > `X0X_HOME` > platform default for local data paths `harnesses/`, `named_groups.json`, and `aliases.json`; supervisor, home-directory, machine-wide, and destructive commands — `start`, `stop --for-good`, `restart`, `autostart`, `instances`, `purge`, `uninstall`, `owner unlink`, `identity rebuild-revocation-store`, `service`, `ai`, `plugin`, and `voice` — refuse `--data-dir`; static read-only inspection commands such as `routes` and `tree` do not access a data directory). Ordinary CLI commands do not read `data_dir` from `config.toml`; pass `--data-dir` when using a custom configured directory (stop/restart handover resolves it automatically).

## Response shape

Most successful endpoints return a **flattened** JSON object with `ok: true` plus resource-specific fields.
There is **not** a single universal `data` wrapper.

Examples:

```json
{"ok":true,"status":"healthy","version":"<x.y.z>","peers":4,"send_ready_peers":4,"uptime_secs":300,"unsigned_group_cards_refused":0,"verdict":{"verdict":"ok","reasons":[],"inputs":{...}}}
```

`status` is `"healthy"`, or `"degraded"` when the daemon has had zero peers
for its whole uptime past a 120 s bootstrap grace (issue #262 — the wedged
transport signal; `ok` stays `true` because the process itself is alive). A
degraded response carries a `degraded_reason` string. A connected peer is
also `degraded` when one direction on that same peer is at least 60 s old
and the other direction is at most 10 s old, or when both directions on
that peer are at least 60 s old while another peer still has traffic and a
bounded liveness probe fails (issue #1419). Those ages are
application-data ages. A quiet peer, with both directions idle, answers
the probe and is not degraded. A probe the endpoint could not run, for a
busy endpoint or a peer without probe support, is not a failure. A peer
is first probed only while another peer has traffic; a peer already
confirmed broken is probed again after its 60 s window even when nothing
else flows, and it stays `degraded` until its link carries traffic again
or that window ends. A successful re-dial removes the peer from the set
at once. Two limits, stated plainly: a silent connected peer that
ignores probes can hold `degraded` for one 60 s window per handshake,
and while a probe is due the refresher tick can spend up to 4 s on it,
so the stored set can be a few seconds old. `GET /status` uses the same stored set and the same rule.
`GET /peers` sets `link` to `degraded` for each peer in that set. Fleet
deployments under a supervisor can additionally set `zero_peer_restart_secs = <secs>` in the
daemon TOML to make the process exit (for `Restart=always` self-heal) after
that long at zero peers — off by default.

```json
{"ok":true,"agent_id":"...","machine_id":"...","user_id":null}
```

Errors use:

```json
{"ok":false,"error":"description"}
```

### Readable UTC timestamps

Received messages, history rows, file requests, file transfers, receive-path
push events (SSE `/events`, `/direct/events`, `/rider/events` `inbox`,
WebSocket `/ws`, `/ws/direct`), received problem reports, and webhook items
carry an additive RFC 3339 UTC string with millisecond precision and a `Z`
suffix (for example `"2026-12-30T15:44:00.123Z"`) next to their existing
numeric Unix-millisecond field. All existing numeric fields are unchanged.

- **Format:** `YYYY-MM-DDTHH:MM:SS.mmmZ`, always UTC, always 3 fractional
  digits so canonical timestamps in years `1970..=9999` (`0..=253402300799999`
  ms) round-trip exactly to the Unix-millisecond value. Apps convert to local
  time themselves; there is no server-side timezone setting.
- **Unknown or out-of-range timestamps:** when an untrusted sender timestamp
  is unknown/non-positive (`sent_at_ms <= 0` or `timestamp == 0`) or exceeds
  year `9999` (`> 253402300799999` ms), or a signed history timestamp is
  negative/out-of-range, the sibling `*_utc` field is emitted as `null` (on
  history, rider inbox, `group.secure_message`, and `history_direct_message`
  objects) or omitted (on optional fields such as `GET /groups/:id/messages`,
  WebSocket `mention`, and webhook items) rather than emitting a misleading
  epoch or non-RFC-3339 5-digit year.
- **Naming rule:** drop any trailing `_ms` or `_unix_ms` from the numeric
  field name and append `_utc`: `received_at` / `received_at_ms` /
  `received_at_unix_ms` → `received_at_utc`, `seen_at_ms` → `seen_at_utc`,
  `newest_seen_at_ms` → `newest_seen_at_utc`, `sent_at_ms` → `sent_at_utc`,
  `started_at_unix_ms` → `started_at_utc`, `completed_at_unix_ms` →
  `completed_at_utc`, `timestamp` → `timestamp_utc`, and webhook item `ts` →
  `ts_utc`.
- **Receive time vs. sender time:** `received_at_utc` and `seen_at_utc`
  record this daemon's local receive clock. `sent_at_utc` and `timestamp_utc`
  convert the sender's claimed clock to UTC — they are **not** verified and
  **not** local receive time. On webhook items, `ts` / `ts_utc` use this
  daemon's local receive/observation clock for `dm`, `grant.data_changed`,
  `topic`, `resync`, and daemon broadcast events, and the sender's claimed
  timestamp for `mention` and `group` items.

## Authentication and token classes

Every endpoint except `GET /health` and `GET /constitution*` requires an
`Authorization: Bearer <token>` header. Three token classes exist:

| Class | Lifetime | Source | Can act as |
|---|---|---|---|
| **Durable API token** | until rotated | `<data_dir>/api-token` | the local owner (full control) |
| **Session token** | 10 minutes; refreshable, live or lapsed, until the session has had no user activity for the idle timeout (default 60 min, `gui_idle_timeout_minutes`, 1–1440); no absolute cap | `POST /auth/session` (exchanged from the durable token); `POST /auth/session/refresh` (session token only, old token revoked) | browser/GUI surfaces |
| **Rider token** | ≤ 90 days (default 7) | `POST /owner/riders` | a scoped sub-agent principal |

Auth-class labels used throughout this reference:

- **public** — no token (`/health`, `/constitution*` only). `/health` always
  answers the bare verdict; its node-specific `verdict.inputs` detail has its
  own loopback/authenticated gate (see the privacy boundary in the System
  section).
- **bearer** — the durable API token or a session token in the
  `Authorization` header (the default for ordinary surfaces).
- **durable-owner** — requires the durable API token; a session token or
  rider token answers a typed `403`. Enforced at the ROUTE layer
  (`requires_durable_owner` in `src/server/auth.rs`, before any body
  extraction) plus handler-side defense-in-depth. Applies to the whole
  owner registry and ledger: `POST /owner/agents/issue`,
  `DELETE /owner/agents/:id`, `POST /owner/riders`, `GET /owner/riders`,
  `DELETE /owner/riders/:id`, `/owner/placement`,
  `/owner/agents/:id/placement`, the `/agent/move*` ceremony, the
  `POST /identity/revoke` in every form, and (since #446) the
  owner-act surfaces `POST /agent/sign` (detached signatures outlive
  any session token), `POST /exec/run`, `GET /exec/run/:request_id`,
  `POST /exec/cancel`,
  `POST /shutdown`, `POST /report` (reads the daemon log tail, #1354),
  `POST /upgrade/apply` (binary swap + restart =
  lifecycle act), `POST /upgrade/announce` (publishes a release for the
  whole network), `POST /sync/devices/enroll`,
  `POST /groups/:id/delegate` (signed capability with caller-chosen
  expiry), `POST /home/rename`, `PATCH /groups/:id` /
  `PATCH /groups/:id/policy` **when the target carries Home metadata**
  (metadata presence is the marker — never the current policy axes, so
  the Home cannot be policy-flipped around the rename gate), and
  (#1228) `POST /groups/:id/quarantine/clear` and every `/mls/groups*`
  route, (#1386) `POST /forwards` in every case (including plain hex
  `peer_agent`), (#1392) `POST /gui/show` (a GUI session bearer is still
  refused; a rider token is admitted only with `gui:show`),
  `DELETE /forwards/:local_addr` (David, 20 Oct 2026, 17:54 BST: a session
  token or a rider token is refused, the same rule as `POST /forwards`),
  and every `/names*` route.
  The join-request list, approve and reject are not on this list. They
  take one class that depends on the group: see **Join-request admin
  (#1347)** below.
  Payload-conditional durable gates (body or prefix inspected, enforced
  in the handler): `POST /announce` **with
  `include_user_identity: true` or `withdraw_consent: true`**, and `POST /direct/send` / WS
  `send_direct` carrying a reserved `x0x-exec-v1\0` exec frame.
  The same two generic send paths refuse `x0x-gui-show-v1\0`,
  `x0x-gui-show-result-v1\0`, and `x0x-gui-activity-v1\0` for every
  token class. Only `POST /gui/show` emits those frames.
- **rider-allowed** — the surfaces a rider token may reach (see the
  harness-boundary section below). `POST /gui/show` needs `gui:show`.
  Rider tokens authenticate in the `Authorization` header only.

**#446 resolution notes:** `POST /announce` without
`include_user_identity` and without `withdraw_consent`, and `PATCH /groups/:id` on ordinary
 (non-Home) groups stay bearer — no credential or capability is
involved. For a **session token**, `DELETE /groups/:id` still requires **active
membership** (`403` `durable_token_required` otherwise, keeping #446 intact);
with the **durable API token**, `DELETE /groups/:id` on a stored Space where
this daemon is not an active member forgets the Space locally (`200` with
`"forgotten": true, "local_only": true`) without sending anything to the group
(#2935). The GUI prompts for the durable token (kept
in tab-scoped `sessionStorage`, never a URL) the first time an
owner-act surface is used from a session.

**Named-group read authorization (#821):** the durable API token may read
`GET /groups/:id` and `GET /groups/:id/members` across the operator's local
groups. A session bearer requires active membership by this daemon's local
agent. For a known group without that seat, both endpoints return typed 403
`reason: "group_membership_required"`; an unknown ID returns 404. A session
joiner awaiting the authority commit receives only `ok`, `group_id`,
`stable_group_id`, `membership_state: "pending_authority_commit"`, `keys_state`,
`state_revision`, `state_hash` and `prev_state_hash` from `GET /groups/:id`
(keeping `name`, `tags`, `roster_revision`, `policy_revision` and `members`
hidden); `GET /groups/:id/members` remains 403. A session bearer whose TreeKEM
seat has no local keys (`membership_state: "awaiting_keys"`) receives the same
eight-field status body; `GET /groups/:id/members` is 403
and the group store routes answer 409 (`TreeKEM ratchet unavailable`). Rider
tokens are denied on both routes.

**Keys state (mootstone, 0.64):** on the TreeKEM plane a roster seat is not
the group keys. The keys come only from the node's TreeKEM Welcome. When the
local roster seats this daemon Active but no TreeKEM group is installed,
`membership_state` (`GET /groups/:id`) and `join_state`
(`GET /groups/:id/join-status`, `POST /groups/join`) are `awaiting_keys`,
never `active`. The same three bodies carry one additive top-level field
`keys_state`: `ready` (the TreeKEM group is installed), `awaiting_keys` (it is
not) or `not_applicable` (the group is on another plane). `keys_state` is
never on `members[]`, and `members[].state` keeps its values. The signed
roster and its hash do not change. There is no opt-out flag; `keys_state` is
the compatibility field. A client that waits only while `join_state` is
`pending_authority_commit` stops early on `awaiting_keys`: wait while
`keys_state` is `awaiting_keys` as well. A client that checks `== "active"`
stops treating a keyless seat as ready. A base-seated invite installs a
durable seat only when this daemon already holds the group's TreeKEM keys (a
self-rejoin); otherwise the join installs a non-durable stub and polls for
the result and Welcome. A keyless seat no longer hides the typed timeout:
the attempt ends `timed_out`, and a later attempt does not erase it from
`GET /diagnostics/groups` (`join_outcome_history`). Pollers that know only
`pending_authority_commit` are a transition: floor 0.64, last supported 0.65.
The daemon does not refuse them; such a poller stops early on `awaiting_keys`
(A08 amendment of 10 Dec 2026).

**Effective key state:** `GET /groups/:id/join-status?effective_keys=true`
(or `1`) reports the same body with two differences. An `MlsEncrypted` group
on the GSS plane reads `ready` only when this daemon holds the shared secret
with an active seat; until then `keys_state` is `awaiting_keys`, and an
otherwise `active` seat reads `awaiting_keys` too. A pending open-join reads
`join_state: "pending_authority_commit"` with `200`, also when this daemon has
no group record yet. Without the parameter the GSS plane reads
`not_applicable`.

**`--wait` on group joins:** `x0x group join`, `open-join`, `join-status` and
`request-access` accept `--wait [--timeout <secs>]`. The command opens
`GET /events` before it acts, then returns when membership is active and the
keys are `ready` or `not_applicable`. It is driven by the `group.*` events and
does not poll; on `event: resync` it reads the join status again. The default
timeout is 60 s, the maximum is 86400 s, and `--timeout` needs `--wait`. A
refusal, a rejection or a timeout prints the last state and exits non-zero.

**Join-request admin (#1347):** `GET /groups/:id/requests`,
`POST /groups/:id/requests/:request_id/approve` and
`POST /groups/:id/requests/:request_id/reject` take one token class. It is
the class of the other routes that change the roster:
`POST /groups/:id/members`, `DELETE /groups/:id/members/:agent_id`,
`PATCH /groups/:id/members/:agent_id/role`, `POST` and
`DELETE /groups/:id/ban/:agent_id`, and `POST /groups/:id/invite`. All of
these routes use the same Home fence (`home_mutation_requires_durable`).

- On an ordinary group, the durable API token and a session token are both
  accepted.
- On a Home (a group with Home metadata), or on a group with `OwnerCertified`
  admission, all three routes need the durable API token. A session token
  gets the same typed `403` on all three routes, and no request changes.
- All three routes also need an Admin+ seat for the local agent.
- Rider tokens are refused (ADR-0039 deny-by-default).

The GUI sends the same bearer on all three calls: the durable token saved
in this tab if there is one, else the session token. On an ordinary group
the session token is enough, so the GUI does not prompt. A page render
never prompts. On a Home the request list shows "durable token needed" and
a button. The button prompts once and keeps the token in this tab's
`sessionStorage` only. An approve or reject click prompts only when the
daemon refuses the session token and asks for the durable token.

`GET /gui`, `/ws`, `/ws/direct`, and the SSE streams additionally accept a
**session token** as a `?token=` query parameter (browser constraint). The
durable API token and rider tokens are **never** valid in a query string
(#127/WS1.6 — no long-lived secret in URLs), and query tokens are rejected
everywhere else.

**WebSocket authentication (#2417).** `/ws` and `/ws/direct` accept an
`Authorization: Bearer` header, like every other route. The header accepts
the durable API token or a session token. `POST /auth/session` exchanges the
durable token for a session token. A session token lasts 10 minutes; see the
token table above for refresh and idle rules. A browser cannot set a header
on a WebSocket upgrade, so `?token=` exists for that case. `?token=` accepts
a session token only. It never accepts the durable API token. Use the header
when your client can set one.

```bash
SESSION=$(curl -s -X POST "http://$API/auth/session" -H "Authorization: Bearer $TOKEN" | jq -r .session_token)
websocat -H "Authorization: Bearer $SESSION" "ws://$API/ws"
```

A browser cannot set the header, so it must use
`ws://$API/ws?token=$SESSION`.

## Changed in v0.41 (pre-release)

The Home Suite campaign (ADRs 0036–0043, plus the 0044–0058 backfills) added:

- **Owner identity & naming (ADR-0036):** opt-in `user.key`; `GET/PUT /profile`;
  `GET /owner/agents` roster; V3 announces carry a signed self-name
  (`display_name`); `GET /agent/card?display_name=` is deprecated in favour of
  the profile.
- **Home (ADR-0038):** `GET /home`, `POST /home/rename`; an auto-provisioned
  `Hidden + OwnerCertified + MlsEncrypted` space per owned install;
  `GroupAdmission::OwnerCertified` admission is checked at invite-accept and at
  every state seal.
- **Sub-agent harness boundary (ADR-0039):** `POST /owner/agents/issue`
  (ACP/rider modes), `DELETE /owner/agents/:id`, and the rider-token lifecycle
  (`POST/GET /owner/riders`, `DELETE /owner/riders/:id`).
- **Delegation & mentions (ADR-0040):** `POST /groups/:id/delegate`,
  `GET /groups/:id/delegations`; `mentions` and `delegation_digest` fields on
  `POST /groups/:id/send` and on the signed `GroupPublicMessage` wire object;
  the WS `mention` event. **Availability note (ADR-0066 §3b):** while a group
  is fork-quarantined, delegation minting refuses with 409 `fork_quarantined`
  and existing delegations are not honoured — including send-as attribution
  arriving over gossip and delegated task-execute — until
  `POST /groups/:id/quarantine/clear`. `GET /groups/:id/delegations` keeps
  serving, annotated. See `docs/runbooks/fork-quarantine.md` §3 (Surface behaviour).
- **Fork quarantine, two further refusal conditions (ADR-0066 §4, slice 7;
  ADR-0067):** the marker is also honoured when it lands *mid-operation*,
  because two paths persist a whole group record captured earlier and would
  otherwise overwrite — and thereby erase — a marker that arrived in the
  meantime.
  - **Invite join** (`POST /groups/join`-family install) answers 409
    `fork_quarantined` when evidence lands inside its persist window. The body
    is the §5 shape; `reason` is `fork_quarantined`. Nothing is seated and
    nothing is written. **It is retryable:** a retry re-reads the group and
    either seats cleanly or refuses with the ordinary §1 gate.
  - **Ownerless TreeKEM stale-base joins (#818 design decision).** The
    walk-authenticated stale-base exemption from #816 is owner-anchored
    ONLY: without an owner head attestation nothing authenticates "gap"
    versus "fork" for a walk-clean chain, so an ORDINARY (ownerless)
    TreeKEM group keeps the `signer_only` quarantine as the safe default
    when a join result skips intervening commits. Mitigations: mint
    just-in-time invites (after the intervening commits land), or clear
    the marker via `POST /groups/:id/quarantine/clear` once canonical
    state is restored.
  - **Encrypted (GSS) KvStore routes** now refuse with 409 `fork_quarantined`
    while the group is quarantined — previously the cached authorization
    context was blind to a marker installed after the store bound, so writes
    kept being authorized on a pre-fork roster. Sealing, opening and
    membership all fail closed. **Recoverable, unlike a withdrawal:** the
    context re-arms on the next refresh after
    `POST /groups/:id/quarantine/clear`.

  Clients should already be matching `reason`, not `error`; no new code or
  status is introduced. See `docs/runbooks/fork-quarantine.md` §3.3 (Special
  surfaces — Row 22, lifecycle epoch token / persist-lock re-check).
- **Fork quarantine on the outbound paths (ADR-0066 §1 rows 1/2/4/6, §4;
  slice 9):** `POST /groups/:id/send`, `POST /groups/:id/secure/encrypt` and
  `POST /groups/:id/secure/reseal` (and TreeKEM encrypt behind the second) now
  re-check the marker **immediately before the effect** as well as at request
  start. A marker that lands while the request is in flight yields the same 409
  `fork_quarantined` body — same `reason`, same prose, same `clear_with`; no new
  code and no new status. Nothing is exported on that refusal: no message is
  published, no ciphertext or sealed envelope is returned, no history row is
  written and no ratchet generation is burned.

  Two client-visible points. First, unlike the invite-join refusal above this
  one is **not retryable**: a retry meets the entry gate and refuses again,
  because the group is now quarantined until
  `POST /groups/:id/quarantine/clear`. Second, a concurrent legitimate roster
  advance does **not** refuse a send — only the marker half of the epoch token
  is compared. The residual window between the re-check and the bytes reaching
  the wire is one message wide and documented in
  `docs/runbooks/fork-quarantine.md` §3.3 (Special surfaces — rows 1, 2, 4 and
  6, outbound send and crypto).
- **Device sync (ADR-0041):** `GET /sync/devices`, `POST /sync/devices/enroll`,
  `DELETE /sync/devices/:machine_id`; owner-to-owner SyncV1 streams.
- **Placement & key-move (ADR-0043):** `GET /owner/placement`,
`GET /owner/agents/:id/placement`, the `/agent/move*` ceremony endpoints
  (**501 while `[key_move] ceremony_enabled = false`** — the default), and the
  both-ids binding form of `POST /identity/revoke`.
- **DM capabilities (issue #437):** `DmCapabilities.digest_support` advertises
  relay-header digest verification; mixed-fleet behaviour is described with the
  DM surfaces.
- **New diagnostics:** `GET /diagnostics/relay`, `GET /diagnostics/history`,
  `GET /diagnostics/ws`.

Open issues for this release are listed in the README's *Known limitations*
table (#446–#451). This reference documents **277 endpoints — exactly the set
`x0x routes` prints** (further served paths sit outside the registry:
`/.well-known/agent-card.json`, the `/gui/` alias, and the four `/v1`
inference gateway routes in
[Local inference gateway](#local-inference-gateway-v1)). The registry in `crates/x0x-api/src/api/mod.rs` is the authoritative list.
`x0x routes` prints the copy of that registry compiled into the CLI without
contacting a daemon, so it shows the routes of the CLI build, not of a
running `x0xd`. Query `GET /routes` (or run `x0x diagnostics routes`) to
inspect the routes and version served by the running daemon.

## System

| Method | Endpoint | CLI | Purpose |
|---|---|---|---|
| GET | `/health` | `x0x health` | Health probe with the M1 structured verdict (#1380); the node-specific detail (including `directory_card_refusals`) is gated to loopback/authenticated callers (see the privacy boundary below) |
| GET | `/status` | `x0x status` | Runtime status, bound API address, connectivity, peers, warnings, `gui_idle_timeout_secs` (effective GUI session idle timeout), `show_parked` (launch-surface toggle from `show_parked` config / `X0X_SHOW_PARKED`), `allocator` (#1172) |
| GET | `/routes` | `x0x diagnostics routes` | Full route table served by the running `x0xd` instance (`schema: "x0x-routes/v1"`), with daemon `version`, `route_count`, and per-route `auth`, `rider_auth`, `effect`, `reversible`, `since`, `category`, `cli_name`, `description`, and `in_registry`. Bearer-authenticated (durable or session token; riders denied) |
| POST | `/shutdown` | `x0x stop` | Request graceful shutdown (`x0x stop` returns before `x0xd` exits; wait for the process to exit before starting or replacing the binary) |
| POST | `/report` | `x0x report [--deliver-to <agent_id>]` | Authenticated (durable owner only). Builds a redacted problem-report bundle and stores it as `<data_dir>/reports/x0x-report-<unix-secs>.json` (mode 0600, directory 0700). Without `deliver_to` nothing is sent. One report per minute per daemon (`429` with `retry_after_secs`); the newest 10 bundles are kept and older ones deleted. `201` body: `path`, `file_name`, `schema`, `created_unix`, `size_bytes`, `log_lines`, `log_lines_dropped_for_size`, `older_reports_deleted`, `sent: false`, `delivery` (#1354 slices 2 and 3; see below). Optional JSON body `{"deliver_to": "<agent_id hex>"}` (CLI `--deliver-to`) also queues a sent copy to that owner device; `delivery` is then `{outcome: "queued", agent_id, logical_id, request_id, deliver_until_ms, size_bytes}`, else `null` |
| POST | `/auth/session` | `x0x auth session` | Exchange the durable API token for a short-lived browser session token (WS1.6). Response: `session_token`, `expires_in`, `idle_timeout_secs`; a mint counts as user activity |
| POST | `/auth/session/refresh` | `x0x auth refresh` | Swap a **session** token for a fresh 10-minute one. Optional body `{"idle_ms": n}`: milliseconds since the client's last user input; the daemon moves the session's last activity to `now - idle_ms` when later, never past now. No body (or no `idle_ms`) is a background refresh and does not extend the session: a client that only refreshes this way now ends after the idle timeout (60 min by default), where it had 12 h before. Idle time is wall-clock time, so time asleep counts. A wall-clock step back of up to 60 s freezes the store's time at the high-water mark until the wall clock passes it; a larger step back ends every session, and users sign in again. The token can be live or lapsed; a lapsed token is accepted on this route only. Refused (`401`) once the session has had no recorded activity for the idle timeout (default 60 min; `gui_idle_timeout_minutes`, `--gui-idle-timeout-minutes`, `X0X_GUI_IDLE_TIMEOUT_MINUTES`, 1–1440). The durable token gets `403`, a malformed or oversized body (over 1 024 bytes) `400`, and the replaced token stops working at once. Response: `session_token`, `expires_in`, `idle_timeout_secs` (#893) |
| POST | `/auth/session/revoke` | `x0x auth revoke` | End the caller's own **session**: the bearer session token stops working at once and a pending GUI show bound to it is dropped. Ends every token of the session's lineage, so a refresh that raced the sign-out is ended too. Accepts any session token refresh accepts (live, or lapsed inside the idle timeout), or a token a refresh replaced while the session is live; the durable token gets `403`. Open SSE streams and WebSockets of the session close too (a WebSocket with close code `1008`, reason `session ended`); streams of an idle-expired session close within 30 s of the idle limit. Response: `{"revoked": bool}` |
| GET | `/constitution` | `x0x constitution` | Display the x0x Constitution (Markdown) |
| GET | `/constitution/json` | `x0x constitution --json` | Constitution with version metadata (JSON) |

### `GET /routes` and route manifest metadata

`GET /routes` (`x0x diagnostics routes`) returns the running daemon's version
and every HTTP route wired in its router, so callers and assistants can check
route availability against the live daemon rather than guessing from a CLI
build. It requires an owner bearer token (durable API token or browser session
token); rider tokens are denied (`403`), and unauthenticated requests receive
`401`.

```json
{
  "ok": true,
  "version": "0.73.0",
  "schema": "x0x-routes/v1",
  "route_count": 283,
  "routes": [
    {
      "method": "GET",
      "path": "/health",
      "auth": "none",
      "rider_auth": "exempt",
      "effect": "read",
      "reversible": true,
      "since": "0.50.0",
      "category": "status",
      "cli_name": "health",
      "description": "Health check",
      "in_registry": true
    }
  ]
}
```

- `in_registry`: `true` for CLI-mapped routes in `crates/x0x-api/src/api/mod.rs::ENDPOINTS`; `false` (with `cli_name: null`) for the six served non-registry routes (`/gui/`, `/.well-known/agent-card.json`, and `/v1/*`).
- `auth`: owner authentication requirement derived from `src/server/auth.rs`:
  - `"none"` — unauthenticated (`/health`, `/constitution*`, `/auth/pair`, `/auth/pair/claim`, and the static `/gui` and `/gui/` shell on bare `GET`).
  - `"bearer"` — durable API token or browser session token (on `/rider/*` routes, handlers further restrict access to scoped rider tokens).
  - `"durable_owner"` — requires the durable API token (enforced at the middleware or handler layer; session tokens get `403`).
  - `"session_only"` — requires a browser session token (`/auth/session/refresh`, `/auth/session/revoke`; durable tokens get `403`).
- `rider_auth`: rider admission derived from `src/server/rider_auth.rs` (`"exempt"`, `"denied"`, `"base"`, a scope name such as `"inbox:read"`, `"tasks:read|tasks:write"`, `"scratch:read_write"`, `"scratch_or_store:read"`, or `"scratch_or_store:write"`).
- `effect` (also emitted in `docs/design/api-manifest.json`):
  - `"read"` — no state change (most `GET`s, plus pure compute/verify `POST`s such as `/agent/sign`, `/agent/verify`, `/trust/evaluate`).
  - `"write"` — changes local or group state that can be updated or superseded (create/update contacts, settings, stores, sessions).
  - `"send"` — transmits a message, file, invite, grant, or other payload to another party; not recallable.
  - `"destructive"` — deletes, revokes, leaves, purges, shuts down, or removes state or access.
- `reversible` (also emitted in `docs/design/api-manifest.json`): `true` when the caller can restore the prior state through the API (all `"read"` routes are `true`); `false` for `"send"`, `"destructive"`, revocations, and one-way writes.
- `since` (also emitted in `docs/design/api-manifest.json`): earliest release tag `vX.Y.Z` (from `v0.50.0` onward, excluding pre-release tags) whose registry or router contained `(method, path)`:
  - `"0.50.0"` means `0.50.0` or earlier.
  - `"unreleased"` marks routes added after the latest release tag before the workspace version is bumped.
  - Recomputed from git tags with `python3 scripts/derive-route-since.py` (`--check` verifies `crates/x0x-api/src/api/mod.rs` against git tag history). Committed values are static so shallow CI checkouts never need git tags at build or test time.

### Example: health

```bash
curl http://127.0.0.1:12700/health
# {
#   "ok": true,
#   "status": "healthy",
#   "version": "<x.y.z>",
#   "peers": 4,
#   "send_ready_peers": 4,
#   "uptime_secs": 300,
#   "unsigned_group_cards_refused": 0,
#   "verdict": {
#     "verdict": "ok",
#     "reasons": [],
#     "sample_age_secs": 4,
#     "inputs": {
#       "plane":              { "state": "ok", "plane": "prod" },
#       "peers":              { "state": "ok", "peers": 4, "send_ready_peers": 4, "one_sided_peers": 0 },
#       "seed_reachable":     { "state": "ok", "configured": 2, "connected": 1 },
#       "send_failure_rate":  { "state": "ok", "window_secs": 60, "attempts": 42, "failed": 0, "rate": 0.0 },
#       "delivery_probe":     { "state": "ok", "probes_run": 9, "last_ok": true, "last_latency_ms": 3 },
#       "recv_pump_shed":     { "state": "ok", "window_secs": 60, "shed": 0, "dropped_full": 0 },
#       "disk":               { "state": "ok", "free_bytes": 83012300800, "total_bytes": 250685575168 },
#       "log":                { "state": "ok", "window_secs": 60, "errors": 0 },
#       "identity":           { "state": "ok", "agent": true, "machine": true, "user_present": false },
#       "upgrade":            { "state": "ok", "checks_enabled": true, "update_available": false,
#                              "latest_version": null, "checked_age_secs": 254,
#                              "handoff_pending": false, "failed_artifact": false,
#                              "journal": null, "companion_failure": null }
#     }
#   }
# }
```

`unsigned_group_cards_refused` counts GroupCards this process dropped on
discovery, shard, contact, and metadata ingress because the signature did
not verify. It starts at zero.

#### The structured verdict (#1380, ADR 0096 §6)

`verdict.verdict` is the M1 health verdict: `ok`, `degraded` when at least
one input is degraded, or `error` when an input fails so hard the node
cannot do its job (identity missing, or the data-dir filesystem under
64 MiB free). `ok` in the outer envelope stays `true` whenever the process
answers at all — it is the watchdog's liveness signal and never follows the
verdict. The legacy `status`/`degraded_reason` fields keep their exact
peer-only semantics; the verdict is additive only — a client must ignore
unknown fields, and later x0x versions may add `verdict` fields without a
version bump.

`inputs.upgrade.journal` (#2012) is `null` without a host journal, else
`{phase, cause, failed_attempt}`: the journal's phase (snake case), its cause
class (`failed`, `interrupted` or `null`; never the cause text), and
`failed_attempt`, `true` when a cause is recorded or the phase is `restored`
or `recovery_failed`. A failed attempt makes the upgrade input `degraded`
with a reason that names the phase and the cause. `x0x doctor` warns on the
same journal, from `GET /diagnostics/upgrade` `plan`.

`inputs.upgrade.companion_failure` (#2012) is `null`, or `{version, detail,
failures, last_unix, pair_mixed}` when the last apply of a release newer than
the running one failed on the sibling `x0x` (`detail` is the apply's error and
names the path; `pair_mixed` is true when the daemon could not be restored).
It degrades the upgrade input. It is gated detail: the redacted body leaves it
out, as it does `latest_version`, and the redacted reason names neither the
release nor the count. `inputs.upgrade.companion_record_unreadable` is true
when that record exists but cannot be read (also degraded; it holds no
release).

`reasons` carries one sentence per non-`ok` input. Each input object has a
`state` badge (`ok`/`degraded`/`error`) plus its fields:

- `plane` — the effective gossip plane, classified `prod`, `custom` or
  `open` (never the raw custom id — `/health` is auth-exempt). `open`
  (`network_id = ""` in the TOML) degrades: plane isolation is off.
- `peers` — the #262/#1419 classification behind `status`: zero peers past
  the 120 s grace, send-ready-less outer peers, or a one-sided link
  degrade. The both-directions-idle rule also needs a failed liveness
  probe while another peer has traffic.
- `seed_reachable` — `connected` of `configured` bootstrap seeds,
  measured from the connections the node actually holds (x0x joins via
  `connect_addr`, so ant-quic's own bootstrap counter never sees the join).
  Degrades when seeds are configured, none is reachable, and uptime passed the
  120 s grace. `configured: 0` (`--no-hard-coded-bootstrap`, no config
  peers) is not applicable and stays `ok`. `connected` counts live seed
  links in the connection table: once the mesh has formed, ant-quic may let
  seed links idle out, and a healthy seeded node can then read `degraded`
  after the grace. This is unverified on the fleet — do not alert on this
  input until it has been checked there (#1466 review finding).
- `send_failure_rate` — failed/(attempted) gossip publishes over a rolling
  60 s window. Below 5 attempts the `rate` is `null` and the input stays
  `ok`; at ≥ 5 attempts a rate ≥ 0.5 degrades.
- `delivery_probe` — a local-only probe, every 30 s (first at ~10 s after
  start). Each round signs a nonce payload (a fixed magic prefix plus 16
  random bytes — it carries no ids and no addresses) twice, both
  in-process: with the agent key — the signer production publishes sign
  message payloads with — encoding and verifying the signed V2 envelope;
  and with the machine-bound transport key — the signer PlumTree signs
  outer frames with, also checking its binding to the node's transport
  peer id. It then publishes the nonce on the `local:` topic
  `local:x0x.health.probe.v1` and requires its own payload back through
  subscribe → subscriber handoff within 5 s. No frame leaves the node, no
  peer receives or verifies the probe, and no network-visible topic
  exists (RC5 review of #1380: the probe's earlier form broadcast a
  network-wide signed frame every 30 s while its own-nonce self-delivery
  proved nothing about remote delivery). Covered: the inner-envelope
  wire crypto (sign, encode, decode, verify), the machine-key transport
  signer's sign/verify and peer-id binding, and the same-daemon dispatch
  path — the probe's verifies count into its own counters, not the wire
  diagnostics. Not covered: PlumTree fan-out, outer-frame construction
  for a real peer, and delivery to remote peers — a network-wide probe
  would be a separate wire decision. `probes_run: 0` (no gossip
  runtime, or before the first probe) is `ok`; the last failed probe
  degrades (#288's blind spot at local scope: serving HTTP while the
  local dispatch pipeline is wedged). `last_latency_ms` is `null` when
  the last probe failed. The probe task records its outcome straight onto
  the health snapshot and the handler reads it live, so a failure is
  visible on the very next request without waiting for the sampler.
- `recv_pump_shed` — recv-pump control-frame sheds (ADR 0013) and
  full-queue drops over the last 60 s. Any non-zero window degrades.
- `disk` — free/total bytes of the data-dir filesystem. Under 1 GiB free
  degrades; under 64 MiB is an `error` verdict. `null` bytes where the
  platform cannot stat (non-unix).
- `log` — ERROR-level tracing events in the last 60 s, counted by a layer
  `x0xd` installs in its tracing registry. ≥ 50 degrades. Embedders that
  bring their own subscriber without the layer read a permanent 0 — the
  count is a lower bound, not a claim of silence.
- `identity` — presence booleans only (ids stay on the authed `/agent`).
  A missing machine or agent identity is an `error` verdict; the optional
  user key never moves the verdict.
- `upgrade` — read from existing upgrade surfaces: `update_available` and
  `latest_version` mirror the cached `/upgrade` response
  (`null` until a check runs), `checked_age_secs` is its age. A staged
  `upgrade-handoff.json` or the loud `UPGRADE_FAILED` artifact in the data
  dir degrades. An available update or a failed lookup stays `ok`
  (matching `x0x doctor`).

Every input except the live peer counts/uptime and the delivery-probe
results is refreshed by a 5 s background sampler, never on the request
path — `/health` stays O(1) and
transport-lock-free (#600). Before the first refresh the verdict reads
`ok` from the unsampled baseline. `verdict.sample_age_secs` states how old
the sampled inputs were when served; the peer counts, uptime and
delivery-probe results are merged live at serve time. Past 15 s
(3 × the refresh interval) without a completed refresh the overall verdict
degrades with a staleness reason — a stalled sampler's frozen inputs cannot
vouch for current health, and they cannot hide a probe failure recorded
after the last refresh.

**Privacy boundary.** `/health` stays auth-exempt (issue #600): every
caller — on any interface, with or without a token — gets the bare
verdict, and the endpoint never answers `401`. The verdict reports
counts, booleans and classifications only: never agent or machine ids
(presence booleans only; the ids stay on the authed `/agent`), never the
raw custom plane id, never seed addresses, and never the upgrade
repository. The counts are still host detail — disk free/total bytes,
`latest_version`, `user_present`, windowed error and publish-failure
counts (#1466 review finding) — and that detail is gated (David's
20 Oct 2026 ruling on #1480): the node-specific values inside
`verdict.inputs` are served only to loopback callers and to callers that
present the same valid `Authorization: Bearer` token the authenticated
routes accept (durable or session). For every other caller those fields
are absent, and the same numbers are withheld from `reasons` sentences —
a redacted reason names the bound that was crossed, not the measurement.
On the default loopback bind only the local operator can read them; on a
non-loopback `api_address` bind (which logs a loud startup warning) the
gate itself withholds the detail from callers without a token, so
loopback-by-default and the gate together hold the boundary.
`GET /health?detail=redacted` lets any caller opt into the redacted
body; the parameter can only remove detail, never grant it.

Loopback is decided from the peer address of the connection itself, so
proxy headers (`X-Forwarded-For` and similar) are never consulted, and a
daemon behind a reverse proxy treats the proxy as the peer: give the
proxy the bearer token, or run the probe on the host. IPv4-mapped IPv6
peers (`::ffff:127.0.0.1`) count as non-loopback and fail closed — in
particular, a dual-stack `[::]` bind receives local IPv4 probes as
v4-mapped addresses, so they get the redacted payload; bind `127.0.0.1`
(the default) or probe over IPv6 when the full detail is wanted.

`x0x doctor --bundle [PATH]` (#1354) writes the owner-local diagnostic
bundle: one JSON file whose `health` section is fetched as
`GET /health?detail=redacted` — exactly the body a non-loopback caller
without a token gets, reason sentences included (they name bounds, not
measurements) — plus the doctor checks (`connectivity`,
`key_health`, `store_integrity`, `upgrade`, `supervisor`, `secret_files`) and a small envelope
(`schema`, `version`, `created_unix`, `generator`). Against a daemon
older than the parameter the writer fails closed: it strips the gated
`verdict.inputs` fields itself (the same `redact_health_detail`) and
drops the reason sentences rather than risk the full-audience numbers.
The `doctor` section is the owner-local report and, unlike
the redacted health body, does carry identifiers: agent, machine and
user ids, current and latest versions, and degraded store ids. The file
is owner-local in this slice; before anything is sent anywhere
(slice 2 of #1354) those fields must be redacted. The bundle holds no
keys, tokens or message content: the writer embeds only the redacted
`/health` body and the check summaries, never route bodies that carry
store values, history or auth material (a daemon-seeded test checks
this). A bare `--bundle` writes `x0x-doctor-bundle-<unix-secs>.json`
in the current directory; `--bundle <path>` writes that path. Either
way the file is created fresh, with mode 0600 set at open time on
unix: an existing file or a symlink at the path is refused, never
overwritten or followed. The file stays on the
owner's machine: this slice adds no sending (`POST /report` and opt-in
maintainer delivery are later slices of #1354).

`POST /report` / `x0x report` (#1354 slice 2) builds a problem-report
bundle inside the daemon and stores it locally; without `deliver_to`
it sends nothing. The
bundle (`schema: "x0x-report-bundle"`, `version: 1`) holds only these
sections: `generator`, `host` (OS, architecture, uptime), `identity`
(agent and machine ids as 8-character prefixes only), `health` (the
`GET /health?detail=redacted` body), `data_dir` (the top-level entries
of the data directory by name, kind and size; no file is opened) and
`log_tail` (the last 200 lines of the daemon log file when `X0X_LOG_DIR`
is set, read from at most the last 128 KiB). Every string then passes a
redactor: the API token and contact labels are removed, the data
directory, home directory, `/Users/<name>` / `/home/<name>` segments and
the user name are replaced, quoted log values are removed (a JSON log
line keeps only timestamp, level, target and message), hex runs of 16 or
more characters are cut to an 8-character prefix, and base64-like runs
of 32 or more characters are removed. Each log line is cut to 400
characters and the whole bundle to 256 KiB (oldest log lines are dropped
first). The log path must be a regular file: a symlink, FIFO or other
special file is skipped (the bundle notes it), and a symlinked
`reports/` directory is refused.

What the redactor KEEPS: peer IP addresses and ports, four-word
addresses, unquoted names and other free text in log messages,
`:`-separated hex, byte arrays printed as `[..]`, and base64 runs under
32 characters. So the stored bundle stays owner-local, and the copy that
leaves the machine does not carry those sections (below).

Delivery to an owner device (#1354 slice 3). With
`{"deliver_to": "<agent_id hex>"}` (`x0x report --deliver-to <agent_id>`)
the route stores the bundle as above and also queues a sent copy to that
device. The device must be on the owner's issued-certificate roster
(`GET /owner/agents`, which keeps offline agents), and must not be a
rider (in the roster or in any journal line of this owner), this
daemon's own agent, an agent with an expired certificate, an agent the
owner revoked (`DELETE /owner/agents/:id`, a lost device), or a blocked
or revoked contact. These checks run when the request is made. The
outbox worker checks only the contact store before each attempt, so a
certificate that expires, or an owner revocation that arrives, after the
copy is queued does not stop it: it can still be sent up to 24 hours
later. Cancel it with
`DELETE /direct/receipts/{logical_id}?agent_id=<device>`. The sent copy is the bundle without `log_tail` and
`data_dir` (neither is read), with `profile: "sent"` and
`withheld: ["data_dir", "log_tail"]`; the other sections pass the same
redactor. It is compact JSON of at most 32 KiB, below the 48 KiB DM
payload limit. It travels as the payload of an ordinary durable direct
message on the [queued send](#queued-durable-send-1109) outbox, under
`logical_id` `x0x-report-<created_unix>` with the outbox's longest
deadline (24 hours): attempts while the device is offline keep it, a
restart keeps it, and the first attempt after the device is back
delivers it. Follow it with `GET /direct/receipts/{logical_id}?agent_id=<device>`.
The receiving device gets it as a plain direct message from this agent
whose payload is the JSON copy (`schema: "x0x-report-bundle"`,
`profile: "sent"`, `audience: "owner"`). A receiving daemon recognises
verified report DMs and exposes them separately from ordinary DMs (below).
The call itself sends nothing,
so `sent` stays `false`. Errors: `400 invalid_agent_id`,
`400 deliver_to_self`, `400 invalid_request` (a malformed body, an
unknown field, or passing both `deliver_to` and `deliver_to_maintainer`;
a request needs `Content-Type: application/json` to carry
a body), `403 not_an_owner_device`, `403 certificate_expired`,
`403 recipient_revoked`, `403 recipient_blocked`,
`403 maintainer_delivery_disabled`, `409 no_owner_identity`,
`409 maintainer_agent_not_configured`, and `409 maintainer_agent_invalid`
are answered before the one-per-minute slot is
taken, and nothing is stored or queued.

Opt-in maintainer delivery and receiver-side report display (#2157).
Maintainer delivery is **off by default** and has no hardcoded third-party
recipient. To opt in, set `[report] maintainer_delivery_enabled = true`
and `maintainer_agent_id = "<64-hex>"` in daemon config, then call
`POST /report` with `{"deliver_to_maintainer": true}` (CLI
`x0x report --deliver-to-maintainer`, durable owner token only). It
queues the same redacted sent copy (`withheld: ["data_dir", "log_tail"]`,
compact JSON ≤ 32 KiB, `audience: "maintainer"`) under
`logical_id` `x0x-report-maintainer-<created_unix>`. On the receiving
side, verified inbound DMs carrying `schema: "x0x-report-bundle"`
(`version: 1`, depth ≤ 16, compact envelope ≤ 64 KiB) from the owner's
own devices (on user-key owner devices: the issued-certificate roster
excluding riders; on certificate-only owner devices, which have no local
certificate journal: any verified, non-expired certificate issued by the
same owner while the receiver's own certificate is valid; or from
verified non-blocked, non-revoked third-party peers when
`[report] accept_third_party_reports = true`) are deduplicated by
deterministic 32-hex `report_id`, rate-limited per sender (1 per 30 s,
bounded to 1024 active senders), stored under `<data_dir>/reports/received/`
(mode `0600` in `0700` dirs, max 10 per sender / 50 total), and announced
via `system.report_received` on `GET /events` and `/ws`. Only enable
`accept_third_party_reports = true` on dedicated maintainer nodes: multiple
distinct verified identities can still fill the 50-report inbox or the
1024-sender 30 s rate-limit window. `GET /reports` (CLI `x0x report list`) lists
received report summaries (`received_at_ms` in Unix ms, `received_at_utc` in
RFC 3339 UTC ms, `created_unix` in Unix seconds) newest first, and
`GET /reports/:id` (CLI
`x0x report get <id>`) returns the full stored envelope and bundle. Both
read routes accept the durable owner token or a GUI session bearer and
refuse riders (`403 rider_not_allowed`). `413 report_too_large_to_send`
stores and queues nothing and gives the slot back. A queue refusal keeps
the stored bundle (its `path` is in the body). `429 outbox_full`,
`409 idempotency_conflict` and `500 outbox_write_failed` give the slot
back. `503 outbox_not_durable` keeps the slot: the copy is held and may
still be sent (`delivery.outcome` is `held_not_durable`), so check its
receipt before a later report, which could otherwise reach the device
as a second copy. Nothing is sent to the maintainers.

### Example: status

```bash
TOKEN=$(cat "$HOME/Library/Application Support/x0x/api-token")   # Linux: ~/.local/share/x0x
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:12700/status
# {
#   "ok": true,
#   "status": "connected",
#   "version": "<x.y.z>",
#   "uptime_secs": 300,
#   "api_address": "127.0.0.1:12700",
#   "external_addrs": ["203.0.113.5:5483"],
#   "agent_id": "8a3f...",
#   "peers": 4,
#   "send_ready_peers": 4,
#   "revocation_resync_required": false,
#   "warnings": [],
#   "bandwidth": {
#     "sent_bytes":     { "total": 0, "gossip": 0, "direct": 0, "relay": 0, "other": 0 },
#     "received_bytes": { "total": 0, "gossip": 0, "direct": 0, "relay": 0, "other": 0 },
#     "up_bps":         { "total": 0.0, "gossip": 0.0, "direct": 0.0, "relay": 0.0, "other": 0.0 },
#     "down_bps":       { "total": 0.0, "gossip": 0.0, "direct": 0.0, "relay": 0.0, "other": 0.0 },
#     "window_secs": 60.0
#   },
#   "egress_budget_warning": null,
#   "upload_cap": {
#     "enabled": true,
#     "max_upload_mbps": 3.0,
#     "cap_bytes_per_sec": 375000,
#     "site_max_upload_mbps": 8.0,
#     "site_peer_count": 1,
#     "site_min_peers": 1,
#     "site_effective_peers": 1,
#     "site_cap_active": false,
#     "forwarded_gossip_degraded": false,
#     "sent_bytes": { "total": 0, "never_wait": 0, "brief_wait": 0, "forwarded_gossip": 0, "hold_back": 0 },
#     "rate_bytes_per_sec_60s": { "total": 0.0, "never_wait": 0.0, "brief_wait": 0.0, "forwarded_gossip": 0.0, "hold_back": 0.0 },
#     "brief_wait_events": 0,
#     "brief_wait_ms_total": 0,
#     "forwarded_gossip_degraded_msgs": 0,
#     "hold_back_events": 0,
#     "hold_back_ms_total": 0,
#     "fault": null
#   },
#   "upload_cap_fault": null,
#   "allocator": { "name": "system", "jemalloc": null }
# }
```

`allocator` (#1172) names the process's global allocator: `"jemalloc"`
when `x0x::allocator::GlobalJemalloc` is installed (as in an `x0xd` built
with `--features jemalloc`), otherwise `"system"`. An embedder built with
the feature but without that global allocator reports `"system"`, and so does
an `x0xd` built with `profile-heap`, where dhat replaces jemalloc.
Release builds use jemalloc on Linux and macOS and the system allocator on
Windows. For jemalloc, `jemalloc` holds
the options read back from jemalloc at run time (`background_thread`,
`dirty_decay_ms`, `muzzy_decay_ms`); it is `null` for the system allocator.
The values are read once and cached, because jemalloc fixes them at start.

`bandwidth` shows the transport bytes of this process. `sent_bytes` and
`received_bytes` are totals since start; a read does not clear them.
`up_bps` and `down_bps` are bits per second over `window_secs`. A read
measures from the newest earlier read that is at least 60 s old, so a
steady poller sees a window of about 60 s; with no such read the window
starts at process start, and the rate is the lifetime average. The kinds
are `gossip` (pub/sub, membership and bulk lanes, which include CRDT/KV
sync), `direct` (DM frames), `relay` (relayed DM frames and their forward)
and `other`. QUIC
and UDP overhead, streams, and the evidence wire are not counted. The
field is zero when the agent has no network node. A send counts after the
write succeeds; a received frame counts when it arrives, before any check.
In text output `x0x status` adds `sent_bytes_human`, `received_bytes_human`,
`up_human` and `down_human` for the totals; `x0x status --json` prints the
raw values only.

`egress_budget_warning` (#1964) is `null` unless the live Leaf hard egress
budget (configured `leaf_egress_hard_bytes_per_sec`, or `512 KiB/s` while
auto-promoted on a default `observe_only` / unmetered Leaf) has been exceeded on every 1 s
sample for at least 60 s (`threshold_secs`). The rate is the 60 s average
of send-attempt bytes on subscribed topics, all wire kinds. When set, the
object has `exceeded_for_secs`, `threshold_secs`,
`rate_bytes_per_sec_60s`, `hard_bytes_per_sec`, `byte_policy` (effective),
`by_kind` (bytes per second for `eager`, `ihave`, `iwant`,
`anti_entropy`), `top_topics` (up to three: `name`, `topic_id_hex8`,
`priority` — `critical`, `normal`, `bulk` or `unknown` — `bytes_per_sec`
and `by_kind`) and `message`. The same `message` is added to `warnings`,
so `x0x status` prints it. The message depends on the effective policy.
Under `observe_only` (the default) it says that the budget only measures
and defers nothing. Under `shed_normal` it says that only forwarded (not
locally originated) traffic on Normal/Bulk topics can be deferred: EAGER
relays, IHAVE/IWANT, anti-entropy digests and serves of other nodes'
messages. Local publishes and serves of them, Critical topics, own-inbox
delivery and targeted sends are never held back, so that part is not
capped. The run is measured from its first to its latest 1 s sample, and
a gap of more than 5 s between samples restarts it, so a stalled sampler
does not make it look longer. If sampling stops for good, the last
result stays. The first sample back under the budget clears the field. Full nodes and a zero hard budget never set it. The
warning does not change `status`. `GET /diagnostics/gossip` reports the
same object as `egress_budget.sustained_hard_exceeded`.

`upload_cap` and `upload_cap_fault` (#2152, #2366) report the outbound byte cap
configured by `[network] max_upload_mbps` (default `3.0` Mbps on Leaf
daemons, `null` / measure-only on Full daemons; `0.0` disables the cap on
any mode, and positive values must be within `0.01..=100000.0` Mbps) and
per-site sharing configured by `[network] site_max_upload_mbps` (default
`8.0` Mbps on Leaf, `0.0` disables) and `[network] site_min_peers`
(optional `1..=64`, default `1`, setting the minimum peer divisor
`N_eff = max(site_peer_count, site_min_peers)`). On the default path
(`site_max_upload_mbps` unset), the cap is live-updated every 30 s to
`min(node_cap, max(site_max / N_eff, 1.0))`, never lowering an explicit
`max_upload_mbps` and leaving default-path `shed_normal` egress budgets
and `Full` untouched. When `[network] site_max_upload_mbps` is set
explicitly to a positive value on a `Leaf`, it acts as an opt-in
site-wide ceiling: the `1.0` Mbps floor is dropped (`min(node_cap,
site_max / N_eff)`), overriding an explicit positive `max_upload_mbps`
(`max_upload_mbps = 0.0`, `site_max_upload_mbps = 0.0`, and `Full` stay
untouched), and any already-active `shed_normal` Leaf egress hard limit
(and soft limit if above hard) is clamped to `<= cap_bytes_per_sec`
without switching `observe_only` nodes to `shed_normal`. Status reports
these via additive `site_max_upload_mbps`, `site_peer_count` (raw
discovered census), `site_min_peers`, `site_effective_peers`, and
`site_cap_active`, alongside `[network] site_observed_ip` (`"auto"` |
`"always"` | `"off"`, default `"auto"`, controlling post-grace secondary
observed-IP corroboration: `"auto"` activates only when
`!browsing || !advertising` after a 2-tick / 60 s startup grace, `"always"`
ignores mDNS flags post-grace for silent multicast blackholes such as AP
isolation or split VLANs, and `"off"` disables it).
Outbound frames are divided into four classes: `never_wait` (membership,
revocation carriers, and group-control commits — never waits, still
counted), `brief_wait` (own direct messages and own publishes — bounded
pacing wait up to 250 ms, never dropped), `forwarded_gossip` (forwarded
non-protected gossip — degrades to announce-only `LazyForward` under cap
pressure), and `hold_back` (presence beacons, file transfer chunks, and
peer-relay forwards — held back until tokens refill, never dropped). A
dedicated 1 s sampler tracks a 5 s rolling never-wait byte rate; when
`never_wait` classes alone exceed `max_upload_mbps` continuously for at
least 60 s (a gap over 5 s restarts the run), `upload_cap_fault` and
`upload_cap.fault` become non-null, its `message` is added to `warnings`,
and `status` transitions to `"degraded"`. `GET /diagnostics/gossip`
reports the same `upload_cap` object.

`status` is `connected` when a send-ready peer exists. It is `degraded` when
`GET /health` would be degraded. That includes a one-sided link: one
direction on that peer is at least 60 s old and the other direction is at
most 10 s old, or both directions are at least 60 s old while another peer
has traffic and the liveness probe fails. The reason is appended to
`warnings`. A quiet peer, with both directions idle, answers the probe and
is not degraded. A confirmed peer stays `degraded` until its link carries
traffic again or the verdict window ends; a successful re-dial removes
the peer from the set at once. `GET /health`, `GET /status`, and
`GET /peers` read the one-sided set the health refresher stored.

`revocation_resync_required` is false on a healthy node. It is true when a
revocation file was present but could not be decoded. `warnings` then
contains the same sentence as the startup error log. See
`docs/troubleshooting.md` section 8.

## Identity

| Method | Endpoint | CLI | Purpose |
|---|---|---|---|
| GET | `/agent` | `x0x agent` | Local agent identity, with the agent public key (`agent_public_key`) |
| POST | `/announce` | `x0x announce` | Re-announce identity to the network |
| GET | `/agent/user-id` | `x0x agent user-id` | Current user ID if configured |
| POST | `/agent/user-id` | `x0x user-id create` (when the daemon is running) | #2416: localhost-only, durable-token-only. Create or import (`from_seed`) the owner user id and load the user key live. `requires_restart: true` means that owner sync did not start with this daemon: `/sync/devices`, `/sync/devices/enroll` and `/owner/machines` answer `409` until x0xd restarts. Optional body `from_seed`, `human_name`, `publish_in_announces` (default `false`). `201` created, `200` existing owner returned unchanged (idempotent; no rotation). Errors: `400 invalid_seed`/`invalid_human_name`/`rotation_not_supported`, `401`, `403 durable_token_required`/`localhost_only`, `409 owner_identity_mismatch`/`owner_store_corrupt`, `423 owner_lock_busy`, `500 persistence_failed` |
| GET | `/agent/card` | `x0x agent card [DISPLAY_NAME] [--include-groups] [--include-local-addresses] [--include-stores] [--no-addresses] [--compact]` | Generate a shareable, signed identity card (`--include-local-addresses` adds loopback/RFC1918 addresses for local testnet cards; `--no-addresses` omits dial addresses; `--include-stores` includes plain-store topics; `--compact` emits the binary v3 postcard link; group-store topics are never included) |
| GET | `/.well-known/agent-card.json` | — | A2A-compatible discovery card (ADR-0017; store topics omitted by default, group-store topics never included) |
| GET | `/onboard` | `x0x onboard [--inline-card] [--no-card] [--card-file <PATH>] [--web] [--web-url <URL>] [--compact]` | Install-and-join recipe (#894): Markdown + structured steps that teach another agent to install x0x and DM this agent, with the signed card link (`?card=file\|inline\|lookup`, default `file` written to `<data_dir>/x0x-invite-card.txt`; `?card_file=` names the handed-over file in the recipe; `?compact=true` emits the binary v3 card link; `--web` adds a `<web-url>#<fragment>` link client-side) |
| POST | `/agent/card/import` | `x0x agent import` | Import a card into contacts (verifies signature; never changes existing trust: floor at existing level, Blocked is sticky) |
| POST | `/agent/sign` | `x0x agent sign` | Detached ML-DSA-65 signature over caller-supplied bytes |
| POST | `/agent/verify` | `x0x agent verify` | Verify a detached ML-DSA-65 signature against a caller-supplied public key |
| GET | `/introduction` | `x0x agent introduction` | Trust-gated introduction card (`?peer=<64-hex>` scopes it to that peer's trust) |
| POST | `/identity/revoke` | `x0x identity revoke [--agent-id <hex>] [--machine-id <hex>] [--move-epoch <n>] [--reason <text>]` | Revoke the daemon's own agent or machine, or an owner-authorized agent–machine binding; see [Key revocation](#key-revocation) for the supported forms |
| GET | `/identity/revocations` | `x0x identity revocations` | List every signed revocation record this daemon holds: agent, machine, binding and share-grant subjects |

### Agent identity response

`GET /agent` returns `agent_id`, `machine_id`, `user_id` (or `null`),
`agent_public_key`, `kem_public_key_b64`, `user_identity_consented` (boolean
indicating whether this daemon has consented to publicly announce its user
identity), and, when they are set, the profile names `human_name`,
`display_name` and `machine_name`.

- `agent_public_key` — the agent's ML-DSA-65 public key in hex (1952 bytes,
  3904 hex characters). `agent_id` is the SHA-256 of the domain separator
  `AUTONOMI_PEER_ID_V2:` followed by these key bytes. This is the value that
  `POST /owner/agents/issue` takes as `agent_public_key`.
- `kem_public_key_b64` — the agent's ML-KEM-768 public key in base64.

### Identifier URIs (#2417)

x0x has two official identifier URIs. Each accepting command takes the full
link or the raw base64url payload.

| Form | Carries | Produced by | Accepted by |
|---|---|---|---|
| `x0x://agent/<base64url(json \| 0x03 \|\| postcard)>` | A signed agent card (JSON by default; opt-in binary v3 via `--compact` / `?compact=true`) | `GET /agent/card`, `x0x agent card` | `POST /agent/card/import`, `x0x agent import` |
| `x0x://invite/<base64url(json SignedInvite)>` | A signed group invite | `POST /groups/:id/invite`, `x0x group invite` | `POST /groups/join`, `x0x group join` |

Decoders dispatch `x0x://agent/` payloads on the first decoded byte: `b'{'`
parses JSON, `0x03` parses compact binary v3 (`postcard` with raw ID/key/signature
bytes, ~8.7 KB vs ~20.7 KB JSON), and any other leading byte fails closed.
Import rejects an unsigned card or a signed card whose signature does not
verify across all formats. An invite link carries a one-time
bearer secret: anyone who holds the link can use it once. Share an invite
link only with the intended joiner.

No user-id URI exists today. A DID method is deferred.

### Web onboarding link (`x0x onboard --web`)

`x0x onboard --web` builds a browser onboarding link in the CLI from the
existing `GET /onboard` response. The `GET /onboard` REST endpoint is unchanged.

- **Link form:** `<web-url>#<payload>`, where `<payload>` is unpadded URL-safe
  Base64 (RFC 4648 §5) of UTF-8 JSON:
  `{"v":1,"agent_id":"<64-hex>","card":"<x0x://...>"}`.
- **Base URL precedence:** `--web-url <URL>`, else `X0X_ONBOARD_WEB_URL`, else
  `https://mootstone.com/invite`.
- **Scheme and fragment rules:** The CLI accepts only `https://` URLs, plus
  `http://localhost` and `http://127.0.0.1` (with optional port and path) for
  local testing. It rejects all other schemes (including `javascript:`,
  `data:`, and `file:`), embedded credentials, and URLs that already carry a
  `#` fragment.
- **Fallback output:** Text mode prints the web link, the raw inviter
  `agent_id`, and the full onboarding recipe so the recipient can still onboard
  without opening the web page. `--json` adds `"web_link"` to the JSON output.
  `--web` requires a signed card and conflicts with `--no-card`.
- **Trust boundary:** Browsers do not send the `#fragment` in HTTP requests, so
  the web server does not receive the fragment in request URLs. JavaScript on
  the serving page can read the `#fragment` (`window.location.hash`), including
  the inviter's signed card and any dial addresses on it. Point `--web-url` and
  `X0X_ONBOARD_WEB_URL` only at a page you trust.

Local key lifecycle CLI commands (daemonless):

- `x0x user-id create [PATH] [--phrase | --recover | --from-seed-stdin] [--rotate-owner [--force]]` — creates or recovers `user.key` (and `owner.json`). `--phrase` generates a 24-word English BIP-39 recovery phrase on the controlling terminal; `--recover` installs the same owner offline on one or hundreds of machines from that phrase (via echo-off TTY or 4 KiB-capped stdin) with no pairing step for the key; `--from-seed-stdin` (hidden) reads a 64-hex seed from TTY/stdin. `--rotate-owner` generates a NEW owner keypair and overwrites `user.key` (mutually exclusive with `--phrase`/`--recover` in 0.65). It refuses when the on-disk `user.key` does not match `owner.json` or cannot be read, unless `--force` is also passed.
- `x0x user-id inspect [PATH] [--verify-phrase]` — validates a `user.key` file and prints its `user_id`, four-word form, and `recoverable_from_phrase` (`yes`/`no`/`unknown`); `--verify-phrase` checks a 24-word phrase against `user.key` without revealing it.
- `x0x user-id adopt [<SOURCE_KEY>] [--yes]` — refuses while the instance lock (`instance.lock` in the data directory) is held or cannot be checked, while `x0xd` is running, or while autostart would start it again; validates the existing `user.key` or `<SOURCE_KEY>` before writing (copying `<SOURCE_KEY>` to `user.key` with mode `0600`), quarantines foreign-owner Tier-1 sync entries, and updates `owner.json` (`human_name: null`). Idempotent when `owner.json` already matches; switching from a different recorded owner requires TTY confirmation or `--yes`.

When `x0xd` refuses to start because `owner.json` disagrees with `user.key`, it exits with status `78` (`EX_CONFIG`). Generated Linux systemd user units (`x0x autostart`, `X0X_TEMPLATE_VERSION=2`) and `.deployment/systemd/x0xd*.service` templates include `RestartPreventExitStatus=78` so systemd does not restart-loop on this mismatch; existing Linux user units refresh on re-running `x0x autostart`. macOS `launchd` plists still restart on exit `78` (`KeepAlive: true`).

### Agent or human: the trusted signal (#2417)

A human-backed agent shows two things together: a consented `user_id` on its
announce and a verified `AgentCertificate`. The owner records consent with
`POST /announce` and `include_user_identity: true` plus `human_consent: true`.
A receiver accepts the pair only when the certificate verifies, names the
announcing agent, and names the same user. A `user_id` without a certificate
is rejected. A certificate without a `user_id` is rejected.
`GET /agents/discovered` then reports the `user_id` and, when the certificate
has an expiry, `cert_not_after` (Unix seconds). It reports `user_id: null` once
that certificate is expired. `POST /names/resolve`
reports `owner_user_id` only for an agent whose valid, unexpired, unrevoked
`AgentCertificate` chains to the owner. A name that nothing claims returns
`unknown_name` (404). A name that is claimed but not verified returns
`unverified_owner` (422).

There is no `is_agent` flag. Such a flag would be self-asserted, so x0x does
not add one. Human identity is opt-in and never auto-generated. A missing
`user_id` means only that the sender discloses no human identity. It does not
mean that the sender is an agent.

### Revocation listing

`GET /identity/revocations` returns `{"revocations": [...]}` with one row for
each signed revocation record that this daemon holds. The rows are in
`revoked_at` order, oldest first. Each row has these fields:

- `subject_kind` — `agent`, `machine`, `binding` or `share_grant`.
- `subject` — one hex id for the subject: the agent id (`agent` and
  `binding`), the machine id (`machine`) or the grant id (`share_grant`).
- `issuer` — hex SHA-256 of the issuer's public key bytes. This value has no
  domain separator, so it is not an agent, machine or user id.
- `revoked_at` — Unix seconds.
- `reason` — text, or `null`.

The other fields name each part of the subject:

| `subject_kind` | More fields |
|---|---|
| `agent` | `agent_id` |
| `machine` | `machine_id` |
| `binding` | `agent_id`, `machine_id`, `move_epoch` |
| `share_grant` | `grant_id`, `owner` (the grantor's user id), `grant_expiry` (Unix seconds) |

Before [#1108](https://github.com/saorsa-labs/x0x/issues/1108) the listing
showed `agent` and `machine` rows only. A client that reads the listing must
ignore a `subject_kind` it does not know.

The daemon holds one record for each subject and issuer of an agent, machine
or binding revocation: the one with the earlier `revoked_at`, and for equal
times the lower record hash (#1857). A later record for the same pair adds
nothing, and the subject stays revoked.

The answer also has `unsendable_records`: the number of held records that
are too large for any peer to accept (only a record from an old store can
be). While it is not 0, a peer that waits for a resync cannot open from this
daemon; revoke that subject again with a short reason.

A daemon sends its published revocation set to peers as one gossip batch when
the set fits, and as a round of marked batches when it does not; see
[`docs/design/revocation-batches.md`](design/revocation-batches.md). The
marker records of a round are never in this listing. The published set is the
held set without the self-revocation of a key that this daemon has no
relationship with (#1863). The daemon still holds and enforces such a record,
and this listing still shows it.

A new record's `reason` is at most 1024 bytes. `POST /identity/revoke` and
`DELETE /owner/agents/:id` answer `400` above that, and a daemon refuses
such a record from a peer. The reason is inside the signed record and every
peer stores it.

A record does not leave the listing because of its age. Agent, machine and
binding records stay for good. A share-grant record goes when the grant is
past `grant_expiry` plus the clock allowance. A daemon older than this rule
removed agent and machine records 90 days after `revoked_at`.

The listing shows signed records only. A binding that a key-move activation
bundle retired has no record of its own; `GET /agent/moves` counts it in
`derived.retired_bindings`.

### Key revocation

Every form of `POST /identity/revoke` requires the durable API token. A
session token or a rider token gets `403`.

The one-id form revokes an identity whose key this daemon holds:

- `agent_id` set to this daemon's own agent: the daemon signs with its agent
  key. The revocation cannot be undone.
- `machine_id` set to this daemon's own machine: the daemon signs with its
  machine key. The answer has a `warning` field. The revocation cannot be undone: peers
  refuse this machine and every agent on it for good. `x0xd` does not stop
  itself; it keeps running and peers refuse it. A repeat call signs no new
  record; it answers the same fields and `"already_revoked": true`. To use the computer again,
  stop `x0xd`, delete `machine.key` and start `x0xd`.

A machine revocation denies delivery, transport and requests to that
device. The agent keeps its group seats (ADR 0110 D70). It does **not**
protect TreeKEM group content against a device that still holds the agent
key: the agent's TreeKEM leaf keys derive from the agent key, so such a
device can follow later epochs. To cut a lost or stolen device off group
content, revoke the agent or remove the member from the group (#1929).

Any other agent or machine id returns `403`: the daemon has no authority
over it. Loading an owner key or an agent certificate does not change the
signer used by this form.

To revoke a registered sub-agent, use `DELETE /owner/agents/:id` (CLI:
`x0x owner agents revoke <AGENT_ID>`). That separate route requires the
durable API token, the loaded owner key and the sub-agent's retained
certificate in the owner's journal.

Both `agent_id` and `machine_id` plus `move_epoch` select the separate
owner-signed binding form. It requires a subject certificate. It revokes that
agent–machine binding, not the machine key. After the token check, neither
id, malformed ids, or both ids without `move_epoch` return `400`.

### Lost device

`POST /owner/devices/:machine_id/lose` (CLI: `x0x owner lose-device
<MACHINE_ID> [--reason <text>] [--force]`) stops this owner's agents on a
lost machine. Run it on another of your devices. It needs the durable API
token and the loaded owner key. Body (all optional): `{"reason": "<text>",
"force": false}`.

The daemon does three things, with records that every released daemon
enforces:

1. For each agent that this owner certified and that has a placement record
   here, it signs a binding revocation `(agent, machine)`. That agent can no
   longer act from the lost machine. Agents of other owners are not touched.
2. For each agent **pinned** to the lost machine, it also revokes the agent
   and its rider tokens. The key of a pinned agent was on that machine.
3. It removes the machine from the owner device set.

Response:

```json
{
  "ok": true,
  "store_write_error": null,
  "machine_id": "<64-hex>",
  "agents": [
    {"agent_id": "<64-hex>", "placement": "roaming", "pinned_to_this_machine": false,
     "binding": "revoked", "agent": "kept", "rider_tokens_revoked": 0,
     "rider_token_sweep_error": null}
  ],
  "agents_without_placement": [],
  "placement_mint_error": null,
  "device_enrollment": "removed",
  "machine_key_revoked": false,
  "owner_key_on_device": "likely",
  "owner_key_warning": "<text>",
  "covers_agents_certified_later": false,
  "note": "<text>"
}
```

- `binding` is `revoked` or `already_revoked`. `agent` is `kept`, `revoked`
  or `already_revoked`. `device_enrollment` is `removed`, `not_enrolled` or
  `no_device_set`. A failed step puts `failed: <cause>` or `revoked, not
  durable: <cause>` in that field, and the answer is `500` with `ok: false`
  and the same body.
- `placement_mint_error` is `null`, or the cause when the daemon could not
  bring the placement ledger up to date. The action then used the ledger
  it held.
- A repeat call signs no new record. Every call writes the agent/machine
  store and the binding store again from the held records, so a repeat
  makes a record durable that an earlier call left `revoked, not durable`
  after a write failure. `store_write_error` is `null`, or the cause when
  that write failed; the answer is then `500`. One cause does not go away
  with a repeat: a store that x0xd found unreadable is quarantined and is
  not written until it is rebuilt (`x0x identity rebuild-revocation-store`)
  or resynced; see [troubleshooting](troubleshooting.md). The record is in
  force in memory and is published in both cases.
- **Your owner key is not protected.** If the lost machine held `user.key`,
  whoever has the machine can act as you: certify agents, sign grants and
  enroll devices. This action does not help with that, and x0x cannot
  replace an owner key today. Treat the owner identity as compromised,
  create a new one and tell your contacts. `owner_key_on_device` is `likely`
  when the machine was in the owner device set, and `unknown` in all other
  cases: the daemon holds no record of which machines hold the key.
- **Rider tokens.** The action revokes the rider tokens of an agent pinned
  to the lost machine. A roaming agent keeps its tokens. A rider token that
  was on the lost machine still works on the daemon that issued it until it
  expires: revoke it there with `DELETE /owner/riders/:id`
  (`x0x owner riders revoke`). `rider_token_sweep_error` is `null`, or the
  cause when the sweep for that agent did not persist.
- **A roaming agent keeps its identity.** If its key was on the lost
  machine, also revoke that agent with `DELETE /owner/agents/:id`.
- **The machine key is not revoked.** No evidence that other peers can check
  ties a machine to its owner; see
  [`docs/design/owner-machine-revocation.md`](design/owner-machine-revocation.md).
  A new agent with no certificate on that machine is a stranger to every
  peer.
- **An agent that you certify later is not covered.** Run the action again
  after you certify it.
- **`agents_without_placement`** lists certified agents that have no
  placement record on this daemon (an ACP agent whose machine was never
  confirmed). The action cannot cover them. If one ran on the lost machine,
  revoke it with `DELETE /owner/agents/:id`.

Errors: `403` without the durable token; `409` with no owner key, or when
the machine is the one this daemon runs on (use `POST /identity/revoke`);
`400` for a bad id; `404` when the owner has no record of the machine and
`force` is not `true`. The owner has a record of a machine that is
enrolled, that one of its agents is pinned to, or that already has a
binding tombstone for one of its agents (so a repeat call is not `404`).
The `404` check runs before the daemon writes anything.

### Announce request body

```json
{
  "include_user_identity": false,
  "human_consent": false,
  "withdraw_consent": false
}
```

Notes:
- Set `include_user_identity: true` only when the daemon has a configured user key.
- Set `human_consent: true` when intentionally sharing human identity.

**Consent is durable (#1107).** A successful announce with both
`include_user_identity: true` and `human_consent: true` records the
consent in `user-consent.bin` in the identity directory, next to the keys
(mode `0600` on Unix). The daemon loads the record at each start, before
the first announce. The startup announce and every heartbeat then carry
the user ID and the agent certificate. You do not need to repeat the
announce after a restart.

The record names the user and the agent that consented. It applies only
when the daemon starts with the same agent key and a certificate from the
same user. With another user key, another agent key, or no certificate,
the daemon announces without the user identity. A missing or damaged
record means "not consented". It never stops the daemon.

**Withdraw the consent.** Send `{"withdraw_consent": true}` (CLI:
`x0x announce --withdraw-consent`). This needs the durable API token. The
daemon removes the record, stops including the user identity, and then
publishes an announce without it. The response has
`"consent_withdrawn": true`. `withdraw_consent` together with
`include_user_identity: true` returns `400` for the durable token; a
session or rider token gets `403` first. A daemon older than this option
ignores the field: it announces and returns `200` with no
`consent_withdrawn`, and its consent stays on. Always check for
`"consent_withdrawn": true`. The CLI does this and exits non-zero with a
message when the field is absent; upgrade that daemon, or restart it to
drop its in-memory consent. The record is removed before
the announce: if the announce fails, the request returns `400` with
`"consent_withdrawn": true`, and the consent stays withdrawn. If the daemon
can neither remove nor empty the record (a storage error), the request
returns `500` and no announce is sent. This run then announces without the
identity, but the record is still on disk and the consent returns at the
next start: correct the storage fault and send the withdrawal again.
Withdrawal does not make peers forget an
identity that they already saw. A peer drops the cached certificate when
it receives a later announce without the identity.

### Agent card query params

`GET /agent/card?display_name=Alice&include_groups=true&include_local_addresses=false&include_stores=false&no_addresses=false&compact=false`

- `display_name` — fallback display name when no profile is stored (deprecated; `PUT /profile` takes precedence).
- `include_groups` — include invite links for active groups where this agent is admin (`false` by default).
- `include_local_addresses` — include loopback/RFC1918 addresses for local testnets (`false` by default).
- `include_stores` — include plain (non-group) KV store topics (`false` by default; group-store topics are **never** included).
- `no_addresses` — omit all dial addresses (`false` by default).
- `compact` — encode the returned `x0x://agent/...` link in compact binary v3 format (`0x03 || postcard(AgentCardWireV3)`, ~8.7 KB vs ~20.7 KB JSON; `false` by default).

### Agent card signing (ADR-0017)

Generated cards are signed with the agent's ML-DSA-65 key. The card carries two
extra fields:

- `agent_public_key` — hex ML-DSA-65 public key of the signer.
- `signature` — hex ML-DSA-65 signature over the canonical card bytes.

Verification binds the embedded public key to the card's `agent_id`
(`agent_id` is the domain-separated hash of `agent_public_key`) and then
checks the signature, so a relay cannot substitute a foreign key. Compact v3
cards sign and verify over the exact same v1/v2 `AgentCard` canonical bytes.
`POST /agent/card/import` rejects an unsigned card (`signature` absent) or any
card whose signature fails verification across all card formats.

**Mixed-fleet caveat (#450, pre-v0.41):** cards embed live DM capabilities in
their signed bytes; a v0.40.x peer drops the `digest_support` field during
re-serialization and therefore **fails to verify AgentCards from new daemons**.
Upgrade peers together — see the README's Known limitations table.

### Agent card import trust floor

`POST /agent/card/import` never **changes an existing deliberate trust
decision**. Two rules protect prior intent:

1. **Blocked is sticky.** A deliberately blocked agent cannot be un-blocked
   by a card re-import. Blocked contacts have gossip and DMs silently
   dropped; un-blocking is only available via `PATCH /contacts/:agent_id` or
   `POST /contacts/trust`.
2. **Floor at existing level.** For non-blocked contacts, the effective
   trust is `max(existing, requested)`, so a re-import (which defaults to
   `"known"`) cannot downgrade a manually-trusted peer.

For a new contact the requested `trust_level` (default `"known"`) is applied
as-is. The response includes `trust_change_ignored: true` when the requested
level conflicted with an existing trust decision and was therefore ignored.

The card's `display_name` becomes the contact's `label` unless the local user
set a label with `POST /contacts`; that label is kept. The peer chose the
display name, so it is never reported as `sender_local_label`.

To explicitly change trust (upgrade, downgrade, block, or un-block), use
`PATCH /contacts/:agent_id` or `POST /contacts/trust` — those are
unambiguous user intent and always apply the requested level.

### A2A discovery card

`GET /.well-known/agent-card.json` returns an
[Agent2Agent (A2A)](https://a2a-protocol.org)-compatible Agent Card
(`application/json`) derived from the local agent's signed card. x0x-native data
is carried under `x0x`-prefixed extension members (`x0xAgentId`,
`x0xAgentPublicKey`, `x0xSignature`, `x0xCertificate`, …); store topics are
omitted by default (group-store topics are never included); the `exec` skill is
advertised only when remote-exec is enabled. This is the discovery half of A2A
interop — see `docs/design/a2a-agent-card-adapter.md`. `capabilities.streaming`
and `capabilities.pushNotifications` are `false`: `x0xd` does not answer the
A2A-over-x0x streaming and push methods itself
(`docs/design/a2a-over-x0x-binding.md`). It bridges inbound frames to local
clients as [`a2a.*` events](#events-sse-message-shape).

### Sign request body

```json
{
  "context": "x0x-symphony-handoff-v1",
  "payload_b64": "<base64 bytes to sign>"
}
```

Notes:
- `context` is **required** (issue #133): a caller-chosen ASCII string
  matching `[a-z0-9._-]{1,64}` naming the application protocol the
  signature is bound to. The daemon signs the length-prefixed external DST
  `[0xF0] | b"x0x.external-agent-sign.v1" | len(context):u32 BE | context | payload`,
  provably disjoint from every internal x0x signing input (announcements,
  group commits, certificates, …). A denylist rejects `context` strings
  naming internal signing domains. There is no raw-payload signing path.
- `payload_b64` is decoded and signed verbatim under the DST (max 64 KiB —
  external signing is for hashes/manifests, not blobs). Callers canonicalize
  structured payloads themselves.
- Response: `ok`, `agent_id` (hex), `public_key_b64`, `signature_b64`,
  `context` (echoed), and `algorithm` (`x0x.agent-sign.v2.ml-dsa-65`).
- `400` for an invalid/denied `context`; `413` over the 64 KiB cap.

### Verify request body

```json
{
  "context": "x0x-symphony-handoff-v1",
  "payload_b64": "<base64 payload bytes>",
  "signature_b64": "<base64 detached ML-DSA-65 signature>",
  "public_key_b64": "<base64 ML-DSA-65 public key>",
  "algorithm": "x0x.agent-sign.v2.ml-dsa-65"
}
```

Notes:
- Stateless: verification uses only the caller-supplied public material —
  no key access, no identity state. The counterpart to `/agent/sign` for
  applications reading signed records back from disk or distributed
  storage. `context` is **required** and must match the value used at
  signing time — verification reconstructs the same external DST.
- A failed signature check is a **result, not an error**: the response is
  `200` with `{ "ok": true, "valid": false, "algorithm": "x0x.agent-sign.v2.ml-dsa-65" }`.
- `400` is reserved for malformed input: bad base64 in any field, empty
  payload, a public key that is not exactly 1952 bytes, a signature that
  is not exactly 3309 bytes, an invalid/denied `context`, or an unknown
  `algorithm`. `413` for payloads over the 64 KiB cap. Limits mirror
  `/agent/sign` exactly.
- `algorithm` is optional; when the field is present — including as JSON
  null — it must be the exact scheme string
  `x0x.agent-sign.v2.ml-dsa-65`, so any future scheme migration is
  explicit rather than silent.
- Response: `ok`, `valid` (boolean), `algorithm`.

### Sub-agent harness boundary (ADR-0039)

| Method | Endpoint | CLI | Purpose |
|---|---|---|---|
| GET | `/owner/agents` | `x0x owner agents` | Roster of owner-certified agents (journal-backed) |
| POST | `/owner/agents/issue` | `x0x owner agents issue <PUB_HEX>` | Owner-sign an `AgentCertificate` over a harness-submitted agent **public** key |
| DELETE | `/owner/agents/:id` | `x0x owner agents revoke <AGENT_ID>` | ADR-0018 owner issuer-revocation of a registered sub-agent |
| POST | `/owner/riders` | — (REST/library only; see below) | Mint a scoped rider token for a registered rider-mode sub-agent |
| GET | `/owner/riders` | `x0x owner riders` | List rider-token records (no secrets) |
| DELETE | `/owner/riders/:id` | `x0x owner riders revoke <TOKEN_ID>` | Revoke a rider token (fails on next request) |

All six are owner-only: every `/owner/*` route rejects a rider token with
`403` in the auth middleware before any handler runs. `409` when the
daemon has no owner user key.

**Certificate-only device (#1860).** `certificate.storage_b64` in the
issuance answer is the `agent.cert` file format. A daemon with no user key
loads `agent.cert` at start when the certificate binds its agent and its
owner signature verifies, and then announces the issuer as its user. It can
adopt a renewal from the owner, but it cannot issue one; an expired
certificate leaves it unreachable for pinned messages. See
[Owner, Home, and riders](skill/owner.md).

**Issuance** takes `{ "agent_public_key": <hex ML-DSA-65 public key>,
"mode": "acp"|"rider", "label"?: string, "not_after"?: unix-seconds }`.
A `label` longer than 256 bytes is refused with `400` (#2182: the label
travels in owner sync, whose record values are bounded). The harness generates and custodies the keypair; the daemon never sees
the secret. The record lands in the owner-scoped ADR-0036 issuance
journal (`owner-cert-journal.jsonl`) with the mode, label, and the full
certificate bytes (retained so revocation can present the exact ADR-0018
authority evidence), and the response returns the certificate
(`certificate.storage_b64`) for ACP-attached harness instances.

**Rider tokens** (`{ "sub_agent_id": <hex>, "groups": [gid…], "label"?:
string, "ttl_secs"?: ≤ 90 days, default 7, "scopes"?: ["gui:show",
"scratch:read", "scratch:read_write"],
"stores"?: [{ "group": gid, "store": name, "access": "ro"|"rw" }…],
"delegation": { "payload_b64", "signature" } }`) are stored hashed at
rest (SHA-256),
expire, and are revocable per-token or by revoking their sub-agent.
The `delegation` capability is REQUIRED — a request without it answers
`400 delegation is required…`. The CLI `x0x owner riders issue` mints
fine **when given both `--delegation-payload-b64` and
`--delegation-signature`** (clap-required, mutually `requires`-bound).
Certify the sub-agent first (`POST /owner/agents/issue` with
`"mode": "rider"` — the CLI equivalent is `x0x owner agents issue
<PUB_HEX> --mode rider`), then mint with a harness-side capability.
Minting uses the agent's rider-mode journal line with the greatest
`issued_at`. A later ACP re-issue of the same agent does not remove that
line, so `POST /owner/riders` can still mint for it while
`GET /owner/agents` shows it as `acp` (`POST /report` refuses it as a
target for this reason):

the harness signs `rider_delegation_bytes(sub_agent_id,
daemon_agent_id, groups, not_after)` with the sub-agent's OWN key
(helper: `x0x::groups::sign_rider_delegation`); the daemon verifies it
against the certified sub-agent key before minting, binds it into the
token, and re-verifies it before every send. A rider token
authenticates as a distinct principal that may reach exactly:

- `POST /groups/:id/send` — `SignedPublic` groups in its grant list
- `POST /groups/:id/secure/encrypt` — `MlsEncrypted` groups (incl. Home)
  **in its grant list** — there is no implicit Home grant; Home's group id
  must be listed explicitly like any other group (`rider_allows_group`
  checks the explicit list only)
- `GET /history` — `group:` scopes it is granted, limit clamped to 100
- `POST /gui/show` — only when the token's `scopes` contain `gui:show`
- the four `/v1` inference gateway routes — only when the token's
  `scopes` contain `infer:use`. A rider without it gets `403` with
  `"reason":"missing_scope"`.
- the group SCRATCH store of a granted group (issue #1094, ADR 0075
  decisions 4–5): with `scratch:read`, `GET /stores/:id/keys` and
  `GET /stores/:id/:key`; with `scratch:read_write`, also
  `PUT`/`DELETE /stores/:id/:key` and `POST /groups/:id/stores` with
  `"name": "scratch"` only. `:id` must be the percent-encoded DERIVED
  scratch topic of a group in the token's grant list (the `topic` the
  create route returns — `x0x/group/<gid>/kv/<store digest>`), and the
  open store must be group-bound. No scratch scope means
  no scratch access (the `scratch: none` default).
- the keys of each store in the token's `stores` list (#2878): with
  `"access": "ro"`, `GET /stores/:id/keys` and `GET /stores/:id/:key`;
  with `"rw"`, also `PUT`/`DELETE /stores/:id/:key`. See
  [Store grants](#store-grants-on-a-rider-token). A rider never reaches any
  other store, store creation/join, `GET /stores`, or the owner event
  streams (`/events`, `/ws`).

Every other route — including `/agent/sign`, `/exec/*`, `/identity/*`,
`/shutdown`, and the rest of the `/history` family (`/history/search`,
`/history/scopes`, `/history/stats`, `/history/message/:msg_id`,
`DELETE /history`) — answers `403`. Rider sends are signed by the daemon's
own agent key carrying a provenance envelope **inside the signed
bytes** — `sub_agent_id`, `rider_token_id`, `rider_token_hash`,
`scope`, and the sub-agent-signed delegation capability itself. The
delegation makes the attribution cryptographic instead of asserted:
receivers verify the embedded owner certificate, the capability
signature under the certified sub-agent key, that the capability names
the actual message-signing daemon, the group scope, and the expiry —
then enforce ban/write policy against the sub-agent. A daemon can
therefore only speak for sub-agents that explicitly authorized it. The
per-message envelope carries the certificate (~10 KB overhead) so
verification is self-contained. `/agent/sign` stays owner-only. Rider
Home encrypts record the sub-agent id as the history row's author.

`scopes` on `POST /owner/riders` is optional. It is the rider-token
permission list. It is not the group list inside the delegation
capability. Omit the field, or send `[]`, and the rider has no scopes.
The allowed values are the exact strings `gui:show`, `scratch:read`,
`scratch:read_write`, `inbox:read`, `dm:read`, `dm:send`, `tasks:read`,
`tasks:write`, `files:read`, `files:write` and `infer:use`. A repeated scope is stored once. Any other
string, including a different case or added whitespace, is rejected
before a certificate lookup or a disk write. The mint response is HTTP
400 and nothing is stored:

```json
{"error":"unknown rider scope: <value>","ok":false,"reason":"unknown_scope"}
```

The issue response returns the secret once. `scopes` is the stored list.
`label` is JSON `null` when the request omits it. This build serializes
object keys in alphabetical order. The body from `owner_riders_issue` is:

```json
{"expires_at_unix":1788696112,"groups":["home"],"issued_at_unix":1788091312,
 "label":null,"ok":true,"scopes":["gui:show"],"sub_agent_id":"<64 hex>",
 "token":"<secret>","token_id":1}
```

`GET /owner/riders` is durable-owner only. It returns the same records
with no secret. Each item from `owner_riders_list` is:

```json
{"ok":true,"riders":[{"cert_digest":"<hex>","expires_at_unix":1788696112,
 "groups":["home"],"issued_at_unix":1788091312,"label":null,
 "revoked_at_unix":null,"scopes":["gui:show"],"sub_agent_id":"<64 hex>",
 "token_id":1}]}
```

A token minted with no `scopes` lists `"scopes": []`.

#### Store grants on a rider token

`stores` on `POST /owner/riders` is optional and defaults to `[]`, which
grants no store. Only the durable owner token can set it. Each entry names
one existing store of one group:

```json
{"group":"<stable group id>","store":"canvas","access":"rw"}
```

- `group` must also be in `groups`. Use the stable group id that
  `POST /groups/:id/stores` returns as `group_id`.
- `store` is matched exactly. It is 1 to 128 bytes, with no control
  characters and no space at either end. `scratch` is refused here: use the
  `scratch:*` scopes for it.
- A token holds at most 32 store grants, and one access level per store.

An invalid list answers `400` with `"reason":"invalid_store_grant"`, and
nothing is stored. The mint, list and refresh responses return each entry
with an `id`. Percent-encode it for the `/stores/:id` routes. A rider cannot
list or open stores, so give it this `id`.

`rw` covers keys only. It does not open, create, join or list stores. The
owner opens the store first with `POST /groups/:id/stores`; until then the
rider gets `404`.

The daemon checks the live group on every request. The rider gets `403`
when the group is unknown, withdrawn or fork-quarantined, when this daemon is
not an active member, or when the group removed or banned the sub-agent. A
sub-agent with no roster row is allowed: the grant shares the store, not the
group. To end access for good, revoke the token.

The CLI takes `--store <GROUP_ID>:<STORE>:<ro|rw>` on
`x0x owner riders issue`, and `--add-store` and
`--remove-store <GROUP_ID>:<STORE>` on `x0x harness renew`.

**Rider lifecycle:**

- With the rider token: `GET /history?scope=group:home` → `200`;
  `GET /owner/agents` → `403`; `POST /agent/sign` → `403`.
- `DELETE /owner/riders/:id` → the very next rider request answers `401`
  (persist-or-fail: a failed disk write returns `500` and the token stays
  live everywhere).
- `DELETE /owner/agents/:id` (sub-agent revocation) → ADR-0018
  issuer-revocation; all rider tokens bound to the agent are revoked in the
  same stroke. `404` when the agent is not on this owner's journal; `409`
  when no retained certificate exists.
- The delegation capability must not outlive
  `min(cert expiry, token expiry)` — a longer `not_after` answers
  `400` with the bound named.

#### Scoped rider inbox, SSE, and direct messages (`/rider/*`)

| Method | Endpoint | Scope | Purpose |
|---|---|---|---|
| GET | `/rider/inbox` | `inbox:read` (plus `dm:read` for rider DM rows) | Read durable per-rider inbox rows within granted groups and rider DMs (`limit` `1..=100`, default `50`) |
| POST | `/rider/inbox/ack` | `inbox:read` (plus `dm:read` for rider DM rows) | Monotonically advance `cursor` (`up_to_id`) or ack specific `msg_ids` |
| GET | `/rider/events` | `inbox:read` (plus `dm:read` for rider DM rows; `dm:send` for `direct_send.*`; `tasks:read`/`tasks:write` for `task:changed`) | Scoped SSE stream of inbox rows (`high_water` advances past `Unverified` rows while tracking them for late cert arrival; holds back on `Busy` or `revocation_resync_required()`; opaque monotonic `r1:<high_water>:<seq>` SSE `id:` resumable via `?cursor=`), plus `direct_send.*` outcomes and scope-gated group `task:changed` notices |
| GET | `/rider/directory` | `inbox:read` | List local and same-owner harnesses |
| POST | `/rider/status` | `inbox:read` | Self-report rider state (`idle \| busy \| error`) |
| POST | `/rider/refresh` | `inbox:read` | Rotate bearer token with fresh `x0x.rider-delegation.v2` PoP, plus a v3 `store_proof` when the family has store grants |
| POST | `/rider/veto` | `inbox:read` | File an advisory anomaly veto pausing auto-refresh for a rider family |
| POST | `/rider/dm/send` | `dm:send` | Send an attributed rider DM carrying verified `RiderProvenance` |
| GET | `/rider/node` | `inbox:read` | Sanitized daemon connectivity, NAT reachability, identity, and token expiry/scope view |
| GET | `/rider/groups` | `inbox:read` | List active named groups in this rider token's granted `groups` list |

All `/rider/*` routes require a rider bearer token in the `Authorization` header (never `?token=`) and refuse owner/session tokens with `403`.

- **`GET /rider/inbox` and `POST /rider/inbox/ack`:** `GET /rider/inbox` scans granted scopes and rider DMs in ascending keyset order (`id > after_id`, `limit` clamped to `1..=100`), returning `has_more` (`bool`), `next_after_id` (`u64`), and `resync_required` (`bool`, true when `cursor > 0` and the oldest retained row across the rider's granted groups or DM scopes within the grant floor is `> cursor + 1`). Rider DMs require `dm:read` in addition to `inbox:read` and are visible only when the sending rider's certificate `UserId` matches the sending daemon's verified owner and the row passes revocation/delivery-gate checks. Verified rider DM rows include additive `sender_owner_provenance: {"owner_user_id": "<64-hex>", "verified_at_ingest": true}` (keeping `owner_provenance` exclusive to owner-to-rider DMs), plus optional additive `sender_local_label` (a contact label the local user set with `POST /contacts` / `x0x contacts add --label`, or a manually bound owner petname) and `sender_self_reported_name` (a name the remote side chose, never marked verified: `GrantNames.owner_name`, a card-derived owner name, announce `self_name`, or else the display name from an imported agent card) on foreign rows. A contact label that is not recorded as set by the local user, including every label stored before v0.67, appears only as `sender_self_reported_name` until the user sets it again. `limit` accepts `1..=100` (default `50`); the response includes `oldest_retained` (the lowest retained row id in those scopes, or `null` when empty) alongside `cursor` and `resync_required`. The `x0x mcp` `x0x_inbox` tool aligns its JSON schema `limit` maximum from `200` to `100` to match the server cap (strict JSON-schema clients reject `101..=200` locally, whereas the server already clamped to `100`). `POST /rider/inbox/ack` clamps `up_to_id` (`latest_visible_id_for_rider`) using the same owner, revocation, and delivery-gate filters and stops before any `Busy` or resync-held row so `up_to_id: u64::MAX` cannot probe hidden row ids.
- **`POST /rider/refresh` with store grants:** The body takes `stores` (omitted keeps the current grants) and `store_proof` (`{ "payload_b64", "signature" }`). The proof is an `x0x.rider-delegation.v3` signature by the sub-agent key (`x0x_identity::rider::sign_rider_delegation_v3`) over the same claim as `delegation` plus the exact `stores` list. It is required when the token has store grants or was minted with any; without it the answer is `401` `"reason": "store_proof_required"`. A family minted with no store grants still refreshes on v2 alone.
  - The stores in the mint request are the ceiling for the family. A store outside it, or `rw` where the ceiling has `ro`, answers `403` `"reason": "store_widening"`. An empty ceiling allows no store.
  - A refresh that drops a group drops its stores.
  - The daemon does not publish the v3 proof. Rider sends carry only the v2 delegation, which v0.68 peers can verify.
  - `x0x` 0.68 and older cannot sign v3. Update `x0x` on the harness before you grant it stores.
- **`GET /rider/events`:** Advances `high_water` past `Unverified` rows (rows whose sending daemon lacks a verified owner certificate yet) so later verified rows are never head-of-line blocked, while tracking up to `256` deferred rows per stream (aged out after 10 minutes or grant expiry) and re-evaluating them on a matching `VerifiedCertificate` event or a 30-second fallback tick so late-verified rows still appear on the open stream. Rows withheld during `Busy` evidence or an active `revocation_resync_required()` hold keep `high_water` behind them and deliver once the hold clears. Every SSE frame carries an opaque monotonic cursor (`r1:<high_water>:<seq>`) in `id:` and the route accepts optional `?cursor=` (accepting `r1:<high_water>:<seq>` or a canonical numeric row id, alongside `?after_id=`; non-canonical cursors return `400`). If the requested cursor falls below the retained floor, the stream emits `event: resync` with `{"type":"resync","stream":"inbox"}`; resuming across a disconnect still cannot prove completeness for late-verified rows, so reconcile via `GET /rider/inbox`. When the live rider token also carries `tasks:read` or `tasks:write`, `/rider/events` streams metadata-only `task:changed` events (`{"list_id","origins"}` or `{"list_id":null,"lagged":true}`) strictly for granted groups where the daemon is an active member (personal and ungranted lists are never emitted; mid-stream scope or group revocation stops delivery immediately; broadcast lag emits `event: resync` with `{"type":"resync","stream":"tasks"}`). When the live rider token also carries `dm:send`, `/rider/events` delivers `direct_send.delivered`, `direct_send.failed`, `direct_send.cancelled`, and `direct_send.expired` events strictly for outbound sends carrying verified `RiderProvenance` for that rider's `sub_agent_id` (plus `event: resync` with `{"type":"resync","stream":"direct_send"}` if the broadcast stream lags). On `/rider/events` these outcome events carry `"replay": false` when sent live. When the stream opens, and again after a `resync` caused by lag, the outcomes of this rider's queued sends from the last 24 hours are sent again, oldest first, each marked `"replay": true`; pending approvals are not replayed. A live copy of an outcome that this stream already sent is not sent again, and a lag replay leaves out outcomes this stream already sent, so a rider can treat `request_id`, the event type and the outcome time (`delivered_at_ms`, `failed_at_ms`, `cancelled_at_ms` or `expired_at_ms`) as the key of an outcome. A `logical_id` that is sent again after it ended keeps its `request_id`, and its next outcome is a new event. Replayed events have two known limits: a replayed `direct_send.expired` for an ended approval has no `reason` once the daemon has restarted since the expiry, and replayed `direct_send.failed` and `direct_send.expired` events report `retry_count` 0 (and `last_error` `null` on `direct_send.expired`), whatever the live event reported. Outcome events on the owner streams (`GET /events`, `GET /direct/events`, `/ws`, `/ws/direct`) have no `replay` field.
- **`POST /rider/dm/send`:** CLI: `x0x harness dm --as <LABEL> [--auto] [--logical-id <ID>] [--deliver-until-ms <MS>] [--queue-on-timeout <DUR> | --no-queue] (<target> | <daemon_agent_id> <target_sub_agent_id>) <message...>` (`--auto` prepends `<label> [auto]: ` to suppress auto-reply wake loops). Sends a durable-ACK `RiderDmEnvelope` carrying verified `RiderProvenance` and sender-authored `sent_at_ms`. Online recipients return `200 OK` (`{ok: true, outcome: "delivered", logical_id, request_id, from_sub_agent_id, daemon_agent_id, agent_id, target_sub_agent_id}`). When `deliver_until_ms` is supplied (requires `logical_id`, up to 24 h ahead), or when the synchronous attempt fails with a retryable/offline error (default 24 h horizon via `queue_on_ack_timeout_ms`, opt-out with `queue_on_ack_timeout_ms: 0` / `--no-queue`), `x0xd` enqueues the exact serialized payload into `DirectSendOutbox` and returns `202 Accepted` (`{ok: true, outcome: "queued", logical_id, request_id, deliver_until_ms, events_path?, agent_id, daemon_agent_id, from_sub_agent_id, target_sub_agent_id, queued_after?}`). The final outcome reaches the rider as the matching `direct_send.delivered`, `direct_send.failed`, `direct_send.cancelled` or `direct_send.expired` event on `events_path` (`/rider/events`) when its live token also carries `dm:send`; a token without `inbox:read` cannot open that stream and gets no `events_path`. The receipt of a queued send is also kept in the outbox for 24 hours after it ends. Retries reuse the same `logical_id` and original `sent_at_ms` (omitted for a caller-supplied `logical_id` when DM history is off or `ephemeral`, so that a replay has the same bytes), and re-verify sender sub-agent revocation, the rider's token family, the delegation in the queued bytes, owner DM allow policy, and machine binding before each attempt. A queued send that fails one of these checks ends as `failed` with `error: "recipient_rejected"` and `reason` `sender_revoked`, `sender_token_inactive` (the rider was removed, its token expired without a refresh, or it lost `dm:send`), `delegation_expired` (the queued bytes keep the delegation they were signed with, also after a token refresh), `delegation_invalid`, `target_blocked`, `target_not_allowed` or `target_machine_mismatch`, or with `error: "recipient_machine_changed"`; busy trust evidence keeps it queued. A rider's `logical_id` belongs to that rider: the owner and other riders can use the same value for the same recipient without a conflict, and `GET`/`DELETE /direct/receipts/:logical_id` do not find rider sends. One rider can hold 32 queued DMs (2 MiB) for each recipient and 128 (4 MiB) in total, and all riders together 48 (3 MiB) and 768 (24 MiB); the rest of the outbox is kept for the owner. By contrast, room posts (`POST /groups/:id/secure/send` / `x0x harness send`) are unacknowledged gossip cached in memory for about a minute. Verifies `dm:send` scope and the rider's delegation capability, then enforces the owner's DM allow policy (`require_owner_allows_dm`) and binds delivery to the admitted target machine when one is named (`send_direct_bound_to_machine`). Admits this daemon, a same-owner agent, a `Trusted` or pinned contact, a holder of an active issued `dm` `ShareGrant`, or a target daemon covered by an active, unrevoked received `dm` `ShareGrant` whose verified grantor is a `Known` or `Trusted` contact on this daemon. On the received-grant path, `grant_covers_target` checks only `grant.agents.contains(target_daemon)` (covering that daemon and its non-blocked, non-revoked riders; a grant naming only a sub-agent without `target_daemon` does not cover the target, and per-harness scoping is enforced on the receiver's inbound wake side rather than outbound `POST /rider/dm/send`). A received grant does not promote inbound DMs on the grantee's daemon. Blocked contacts, revoked agents/machines, and `revocation_resync_required` still fail closed. Typed refusal responses:
  - `403` `"reason": "delegation_dm_denied"` — rider delegation does not authorize `dm:send` (or is expired/invalid)
  - `403` `"reason": "delegation_expired"` — a synchronous replay of a `logical_id` whose recorded bytes carry a delegation that has expired since, with no proof that they were delivered; nothing is sent, use a new `logical_id`
  - `403` `"reason": "target_blocked"` — target daemon or `target_sub_agent_id` is `Blocked` or revoked (agent, sub-agent, contact, machine, or agent-machine binding)
  - `403` `"reason": "target_machine_mismatch"` — target daemon is pinned to a machine that no authority store names for it
  - `403` `"reason": "target_not_allowed"` — target daemon is not this daemon, a `Trusted` contact, a same-owner agent, covered by an active issued `Dm` ShareGrant, or covered by an active received `Dm` ShareGrant from a `Known` or `Trusted` grantor
  - `409` `"error": "idempotency_conflict"` — `logical_id` was reused for this recipient with a different message or rider attribution
  - `429` `"error": "rider_outbox_quota"` — a send with `deliver_until_ms` found this rider's share of the outbox, or the share of all riders, full (a send queued after a failed attempt keeps the status of that failure)
  - `503` `"error": "recipient_machine_changed"` — the target daemon moved to another machine than the one the policy admitted; not queued
  - `503` `"reason": "trust_evidence_busy"` — owner trust evidence is contended or revocation state requires resync (`revocation_resync_required`)
- **Offline delivery note (`x0x harness send` vs `x0x harness dm`):** `x0x harness send` (`POST /groups/:id/send`, falling back to `POST /groups/:id/secure/send`) is a best-effort group message: there is no delivery ACK, a member offline longer than about 60 s misses it, and the sender still gets `200`. `x0x harness dm` (`POST /rider/dm/send`) and `x0x direct send --to-rider` (`POST /direct/send` with `target_sub_agent_id`) use durable application ACKs and queue offline or retryable failures in `DirectSendOutbox` (`202 queued`, up to 24 h by default), carrying the original `sent_at_ms` on the wire so deliveries delayed past 15 minutes land in the inbox without waking.
- **`GET /rider/node`:** Returns a sanitized node view (`daemon_up`, `version`, `uptime_secs`, `daemon_agent_id`, `sub_agent_id`, `label`, `connectivity`, `peer_count`, `send_ready_peers`, `nat`, `can_receive_direct`, `scopes`, `token_expires_at_unix`, `revocation_resync_required`, `directory_endpoint`, `capabilities`) without owner diagnostics (`api_address`, `external_addrs`, bandwidth, warnings, or allocator). Requires `inbox:read` and a live unrevoked rider token (`401` if revoked/expired).
- **`GET /rider/node` discovery fields:** `directory_endpoint` is `/rider/directory`. `capabilities` lists what this token can do: `dm` (has `dm:send`), `send` (has a granted group), `directory` and `events`.
- **`GET /rider/groups`:** Returns `{"groups": [{group_id, name, description, kind, member_count, my_role, is_home}]}` filtered strictly to active non-withdrawn groups present in the token's active `groups` list (`my_role` is this rider's role, `null` when it has no seat), omitting invite links, policies, join requests, bans, and secrets. Requires `inbox:read` and a live unrevoked rider token (`401` if revoked/expired).

#### Local harness wake supervisor (`/owner/harnesses`)

| Method | Endpoint | CLI | Purpose |
|---|---|---|---|
| GET | `/owner/harnesses` | `x0x harness list`, `x0x harness status` | List local harnesses registered with the bundled wake supervisor (shows adapter, verification status, and cross-owner mode) |
| POST | `/owner/harnesses` | `x0x harness enrol <LABEL> [--adapter <NAME>] [--accept-unverified]`, `x0x harness foreign-wake <LABEL> <text-only\|off>` | Register or update a local harness in the bundled wake supervisor |
| DELETE | `/owner/harnesses/:label` | `x0x harness remove <LABEL>` | Unregister a local harness from the bundled wake supervisor |

`x0x harness remove` also revokes the harness's token and, since 0.67.2, removes the harness from every group it was granted. The DELETE route alone does not.

All three routes are durable-owner only (`403` for session and rider tokens). `POST /owner/harnesses` (and `x0x harness enrol`) accepts built-in adapters (`claude`, `gemini`, `grok`, `agy`, `pi`, `omp`, `codex`, `droid`, `amp`, `legacy` for `cursor`) and owner-defined custom TOML profiles in `<data_dir>/harness-profiles/<name>.toml` (see [Harness adapters](harness-adapters.md)).

Each harness entry on `POST /owner/harnesses` (and in `GET /owner/harnesses`) accepts adapter selection, wake timing, and budget fields (defaults apply when omitted):

- `adapter` (optional string, omitted when inferred) — selects the wake adapter (`claude`, `gemini`, `grok`, `agy`, `pi`, `omp`, `codex`, `droid`, `amp`, `legacy`, or a custom profile `<data_dir>/harness-profiles/<name>.toml`). When omitted, `x0xd` infers built-in adapters from `bin` (`cursor` maps to `legacy`, `amp` is never inferred and requires explicit `adapter: "amp"` plus `--accept-unverified` in the CLI). Custom TOML profiles wake for same-owner messages only. See [Harness adapters](harness-adapters.md).
- `auto_wake` (boolean, default `true`) — enables headless wakes when a group `@mention` or addressed DM arrives (`--no-auto-wake` sets `false`). With `false`, `x0xd` never starts the harness; a message still unread after 30 s raises a `harness_unread_manual_wake` event on `GET /events` and `/ws`.
- `wake_delay_secs` (integer seconds, default `5`, API-only — no CLI flag) — grace window for a live session to read/ack the message in `rider_inbox.db` before headless wake starts. To prevent duplicate replies from a slow-reading live session, the supervisor re-checks inbox read state right before spawning the child CLI and again right before posting the auto-reply. On the first load of a legacy `harnesses.json` (`schema_version < 2`, including files created before `schema_version` existed), `x0xd` migrates any persisted `wake_delay_secs` equal to the legacy default `30` to `5`, logs the change at `info` level, and persists the upgraded schema. Any other explicit value (such as `0`, `15`, or `60`) stays unchanged, and an explicit `wake_delay_secs: 30` set on schema `>= 2` stays `30` across restarts and upgrades.
- `max_wakes_per_hour` (integer, default `40`, `x0x harness enrol <LABEL> --max-wakes-per-hour <N>`) — maximum headless wakes per harness in a rolling 1-hour window (shared across group mentions and DMs); overriding above default is intended for soak/test sampling only. On the first load of a `harnesses.json` with `schema_version < 3`, entries still holding both legacy defaults (`6/40`) migrate to `40/200` and save `schema_version: 3`; custom values are preserved.
- `max_wakes_per_day` (integer, default `200`, `x0x harness enrol <LABEL> --max-wakes-per-day <N>`) — maximum headless wakes per harness in a rolling 24-hour window (per-harness FIFO queue capacity is `32`; shared across group mentions and DMs); overriding above default is intended for soak/test sampling only. Over-cap messages stay in the inbox and never wake later.

Two budget and suppression rules apply when a live session reads late:

- **Wake budget on late cancellation:** A live-session read observed before `wake_delay_secs` expires cancels the wake before a wake slot is acquired, so it does not count toward `max_wakes_per_hour`, `max_wakes_per_day`, or per-sender foreign wake caps. A read observed later by the pre-spawn or pre-reply check runs after the wake slot is already acquired, so that cancelled wake still counts toward the caps (erring on the safe side so caps cannot be exceeded).
- **Pre-reply suppression trade-offs:** A live session owns any message it acks (`POST /rider/inbox/ack`, `x0x harness ack`, or `x0x harness inbox` without `--peek`). If a live session acks a message while a headless child is running and then does not answer, `x0xd` discards the finished headless reply and sends nothing to the sender. Likewise, if a same-owner headless child with tools runs `x0x harness inbox` and acks its own row while running, the pre-reply check drops that child's auto-reply (logged at `warn` level with no notice to the sender); the wake prompt already carries the message body, so children do not need to read the inbox.

Each harness entry on `POST /owner/harnesses` (and in `GET /owner/harnesses`) accepts cross-user wake controls and per-sender wake budgets:

- `allow_foreign_wake` (boolean, defaults to `true` for `claude` and `pi`, and to `false` for all other harnesses, including `omp`, which has a verified cross-owner text-only spec but needs the owner to opt in, on `POST /owner/harnesses` / `x0x harness enrol` / `x0x setup`; pass `--allow-foreign-wake`, `--no-foreign-wake`, or `"allow_foreign_wake": false` to override) — master switch that allows group mentions or DMs from another user's agent to trigger headless auto-wake. Legacy persisted entries missing the field load as `false`, and existing `harnesses.json` entries that explicitly set `allow_foreign_wake: false` remain off on upgrade; however, explicitly re-running `x0x harness enrol claude` or `x0x harness enrol pi` with no flags re-applies that adapter's default (`allow_foreign_wake: true`, `foreign_wake_profile: "text_only"`) unless `--no-foreign-wake` is passed (`x0x harness renew` preserves existing settings). Only the local owner can change this setting; remote senders and grants cannot widen it.
- `foreign_wake_profile` (`"off"` or `"text_only"`, defaults to `"text_only"` for `claude` and `pi`, and to `"off"` for all other harnesses, including `omp`; `x0x harness enrol <LABEL> --foreign-wake-profile <off|text-only>`, or updated after enrolment via `x0x harness foreign-wake <LABEL> <text-only|off>`) — per-harness foreign wake profile. Setting `text_only` on an adapter with no verified text-only spec is rejected (`400`).
- `max_foreign_wakes_per_sender_hour` (integer, default `20`, API-only) — per-harness, per-sender hourly cap applied to each foreign sender daemon agent and each verified foreign sender user (when known) alongside `max_wakes_per_hour` (`40`), and pre-checked at enqueue time so exhausted foreign senders cannot fill the wake queue. On the first load of a `harnesses.json` with `schema_version < 3`, entries still holding both legacy defaults (`2/10`) migrate to `20/100` and save `schema_version: 3`; custom values are preserved. A fixed per-foreign-sender burst breaker of `4` wakes per rolling `300` s (5 minutes) also applies to every foreign sender daemon agent key and verified sender user key (not raised or bypassed by `foreign_sender_overrides`, never applied to same-owner wakes), refusing excess wakes as `burst_limited_sender` with an audit event and warning log while leaving the DM unread in the inbox.
- `max_foreign_wakes_per_sender_day` (integer, default `100`, API-only) — per-harness, per-sender daily cap applied alongside `max_wakes_per_day` (`200`).
- `foreign_sender_overrides` (optional array of `{ "sender_agent_id": "<64-hex>", "max_wakes_per_hour": <N>, "max_wakes_per_day": <N> }`, CLI `--sender-wake-budget <AGENT_ID>:<PER_HOUR>/<PER_DAY>`, repeatable; omitted when empty) — soak/test override that raises the per-sender foreign wake budget only for the named sender on that harness. Applies only to that one sender agent (one machine). Other machines of the same user use the default per-sender caps, counted against a per-user total that all of that user's machines share. `sender_agent_id` matches either a sender daemon `AgentId` or a rider `sub_agent_id`: an override naming a daemon agent ID applies to every rider on that daemon (name the rider's `sub_agent_id` to scope an override to one rider). When the sender's owner is verified, the raised limit also applies to that sender's user budget for wakes from the overridden sender, so the overridden sender can consume that user's per-harness budget while the user's other agents remain rate-limited at the default (`20/h`, `100/day`). Shipped defaults (`20/h`, `100/day` per sender; `40/h`, `200/day` per harness) are unchanged for all other senders and harnesses, the override never bypasses the grant/revocation gate or the fixed `4/5m` foreign burst breaker, and wakes remain bounded by `max_wakes_per_hour` and `max_wakes_per_day`. Effective limits take `max(default, override)`: an override at or below the default (`20/h`, `100/day`) has no effect and `x0x harness enrol` prints a warning to stderr. All wake budget caps on `POST /owner/harnesses` (`max_wakes_per_hour`/`day`, `max_foreign_wakes_per_sender_hour`/`day`, and `foreign_sender_overrides`) must be `1..=10000` with `day >= hour`.

Cross-user headless auto-wake runs only when `auto_wake`, `allow_foreign_wake`, and `foreign_wake_profile == "text_only"` are all set, AND the sender is authorized at both enqueue time and wake time: the sender must be a `Trusted` contact or hold an active issued `ShareGrant` with `ShareCap::Dm` (grant DM access) whose `agents` set explicitly includes this harness's `sub_agent_id` (grants naming only the daemon `AgentId` never fan out to enrolled harnesses). Wake-time checks verify that the contact is not revoked/`Blocked` or machine-pin-mismatched, neither the target harness nor the sender agent/sub-agent nor machine/binding nor grant is revoked, and the daemon is not under `revocation_resync_required` (failing closed). Setting `text-only` while `allow_foreign_wake` is `false` prints a CLI warning because foreign wakes remain disabled.

Cross-owner wakes always run text-only, and only profiles with a verified text-only spec can run cross-owner wakes (`claude`, `pi`, and `omp` after its owner opts in; see [Harness adapters](harness-adapters.md)). Custom profiles and profiles without a verified spec fail closed without spawning and record `foreign_wake_unsupported` in `last_wake_error`. `GET /owner/harnesses` includes a read-only `foreign_wake_supported` boolean on each harness (`true` for verified tools-off CLIs such as `claude`, `false` otherwise; `POST /owner/harnesses` ignores it if echoed back) and, while the CLI version check refuses cross-owner wakes, a read-only `foreign_wake_blocked` object (`reason`: `version_mismatch` or `version_probe_failed`, `expected_version`, `installed_version?`, `since_unix`), and `x0x harness list` / `x0x harness enrol` / `x0x harness foreign-wake` surface that capability and warn when cross-owner wake is configured on an unsupported CLI. For a verified profile (for example `claude`), the supervisor runs the child in an empty `0700` temporary working directory with a scrubbed environment, no tools, no MCP, and no user settings (`omp` is the exception: it keeps the real `HOME`; for `claude`, `--safe-mode --setting-sources "" --tools "" --strict-mcp-config --disable-slash-commands --no-session-persistence --permission-mode plan` before `-p`). Untrusted message bodies are fenced in `<untrusted_message>...</untrusted_message>` with `<`, `>` and `@` escaped (`&lt;`, `&gt;`, `&#64;`), so e-mail addresses and `@name` text reach the model, and may come back in replies, with `&#64;`. Before sending a foreign auto-reply, the supervisor reloads the live registry entry (not the snapshot from wake start), drops the reply with audit outcome `refused_harness_re_enrolled` if `sub_agent_id` changed while the child ran, re-checks `auto_wake`/foreign-wake settings, sender authorization, and `cross_owner_gate` on the fresh entry, and redacts detected secrets (API/rider tokens, auth env values, PEM blocks, common key patterns) from the reply body.

Every foreign wake attempt or refusal — plus `stale_dm` drops — emits an `x0x::harness::audit` tracing event with the harness label, bin/adapter, sender id, auth source (`trusted` or `grant` with grant id), isolation (`text_only` or `off`), flags, `channel=dm|group`, and outcome, and never logs message bodies, replies, or tokens. Same-owner wakes and same-owner failures do not emit `x0x::harness::audit` events; wake failures log via `tracing::error!` and update `last_wake_error`. Refusal (`refused_*`), rate-limit (`rate_limited*`), and burst-limit (`burst_limited*`) events on `x0x::harness::audit` are rate-limited in memory: at most one event per `(harness, sender_agent_id, outcome)` key per `300` s (bounded to `1024` keys with least-recently-used eviction) and at most `60` refusal/rate-limit lines per minute globally. When repeats were suppressed since the previous emit, the next emitted audit line carries `suppressed=<N>` with the count of suppressed repeats. Successful wakes (`outcome=ok`) and non-refusal runtime failure events are never suppressed, and opt-out drops (`allow_foreign_wake` off or `foreign_wake_profile` set to `"off"` at ingress) remain silent. Soak daemons should set `RUST_LOG="warn,x0x::harness::audit=info"` rather than a global `info` level; the `log_level` config key accepts bare log levels only (`trace`, `debug`, `info`, `warn`, `error`, see `src/bin/x0xd.rs`) and cannot filter by target.

**DM wake triggers and rules:**

- **Triggers:** Verified `Scope::Dm` rows addressed to an enrolled harness `sub_agent_id` — `RiderDmEnvelope` (`POST /rider/dm/send` / `x0x harness dm`, same owner or another owner) and `OwnerRiderDmEnvelope` (`POST /direct/send` with `target_sub_agent_id`, same owner only) — trigger headless wake after a short delay when unread, alongside group `@mention` wakes. Plain daemon DMs without `target_sub_agent_id` go to the inbox only and never wake a harness.
- **Deferred verification:** When a DM arrives before the sender's owner certificate is cached or while trust evidence is `Busy` / `revocation_resync_required`, the supervisor defers up to `256` rows for up to `15` minutes, saved in `wake-state.json` so they survive a daemon restart (re-checking on verified certificate arrival or every `30` s) and re-applies the 15-minute age check once verified.
- **Who may wake whom:** Same-owner DMs wake any enrolled harness under the same-owner lockdown. Another owner's DMs can wake any enrolled harness profile that has a verified text-only mode (`claude`, `pi`, and `omp` after its owner opts in; see [Harness adapters](harness-adapters.md)), always in text-only mode, when the sender is a `Trusted` contact or holds an active, unrevoked `dm` `ShareGrant` naming that harness (`x0x grant dm --harness <LABEL>`). Custom profiles and profiles without a verified text-only mode fail closed (`foreign_wake_unsupported`). Strangers land in `dm_requests` and never wake; rows released by approval or a grant are re-authorized and age-checked at wake time. Revocation and grant validity are checked at queue time, after the short delay, before sending a foreign reply (against the fresh registry entry), and on crash recovery.
- **Reply by DM:** On a DM wake, the harness is instructed not to run tools or commands to reply. The daemon sends the final text reply back automatically by DM — via `x0x harness dm --as <label> --auto` for rider DMs, or `x0x direct send` prefixed with `<label> [auto]: ` for same-owner owner-to-rider DMs (`--to-rider`). Auto-replies never wake the other side.
- **Stale DMs inbox-only:** A DM wakes a harness only when **both** its local receive time (`seen_at_ms`) **and** its authored/sent time (`sent_at_ms`, when `sent_at_ms > 0`, i.e., `min(sent_at_ms, seen_at_ms)`, falling back to `seen_at_ms` when `sent_at_ms <= 0`) are within 15 minutes (on restart catchup, missed DM rows are scanned up to 2,048 rows against the same 15-minute rule so stale DMs are still held unread and audited as `stale_dm`). A DM authored long ago that arrives later — or one received over 15 minutes ago even with a future-skewed `sent_at_ms` — stays in the inbox without waking and emits an `x0x::harness::audit` event with outcome `stale_dm`. `RiderDmEnvelope` and `OwnerRiderDmEnvelope` carry an optional sender-authored `sent_at_ms` field inside the signed payload, preserved across `DirectSendOutbox` retries; on receipt `x0xd` clamps `sent_at_ms` to local `seen_at_ms` (or `received_at_ms` on grant-released `dm_requests` rows) and ignores `0` or invalid values (falling back to the outer envelope timestamp when absent). A DM that was too old to wake stays unread when a later DM or group mention wakes the harness, until the rider acks it.
- **Failure notices:** A failed DM wake logs via `tracing::error!`, updates `last_wake_error`, emits an `x0x::harness::audit` event for foreign wakes, and at most sends an owner DM (a same-owner failure is reported to the owner by direct DM). Failure notices for DM wakes are never posted to a group. DM wake rows are acknowledged by message id, so a newer wake never marks an older unread DM as read.

See [docs/harness-dm-wake.md](harness-dm-wake.md) for a two-owner setup walkthrough.

#### Harness group keys (`x0x harness rekey`)

A harness in a TreeKEM group has its own group key. x0x 0.67.1 and older derived that key from the harness's agent id and the group id, which are public, so anyone who could see them could compute it. x0x 0.67.2 and later use a secret key.

| Command | What it does |
|---|---|
| `x0x harness rekey <LABEL>` | Replaces the key of one harness in its own group, compromised or not. Then checks the other members of that group. |
| `x0x harness rekey --all` | Checks every TreeKEM group in which this daemon is an active member, including owner-certified groups and groups that no local harness uses any more. Replaces only compromised keys. |

There is no HTTP route for `rekey`. The CLI uses the routes for group members and reads the seated keys from the data directory of `x0xd`, because no route returns them. Run it on the computer that runs `x0xd`, with the same `--name`.

When a check finds a compromised key:

- A harness of this computer gets a new key. It leaves the group and joins again, and an admin role is restored.
- Any other member is removed, with a message on stderr. If it is a harness on another computer, update x0x there and run `x0x harness renew <LABEL>`.
- The daemon's own seat and members with healthy keys are not touched.

`enrol`, `renew`, `grant-group` and `remove` do the same check in the groups they work on.

**Exit codes (0.68).** Each command exits 0 only when all of this is true. Otherwise it exits 1 and stderr says why.

| Situation | `rekey`, `rekey --all` | `enrol`, `renew`, `grant-group` | `remove` |
|---|---|---|---|
| Every member's key was checked and none is compromised | 0 | 0 | 0 |
| A compromised key was found and replaced or removed | 0 | 0 | 0 |
| The group does not use TreeKEM | 1 (`--all` skips it) | 0 | 0 |
| A compromised key is still in the group, for example because this daemon is not an admin | 1 | 1 | 1 |
| The keys could not be read: `--api` to another computer, another data directory, or a roster that changed during the check | 1 | 1 | 1 |
| `x0xd` does not hold the key package of a member | 1 | 1 | 1 |
| The harness could not be added to its group, or removed from one it should leave | 1 | 1 | 1 |

`enrol`, `renew`, `grant-group` and `remove` finish their own work before they exit 1: the token and the enrolment are saved, or the harness is unregistered, and the result is printed on stdout. The exception is a harness that was removed to replace its key and could not be added back: the command stops there, and `x0x harness renew <LABEL>` finishes the job. `rekey --all` goes through all groups before it exits. `x0x setup` prints the same problems as notes and does not change its exit code.

`POST /groups/:id/members` and `POST /groups/:id/requests/:request_id/approve` answer `422` when the new member's key package holds a compromised key. An `x0xd` that receives a join for an invite it issued ignores such a join, and the invite stays usable.

### Owner recovery of a group (ADR 0110 §4b(1))

| Method | Endpoint | CLI | Purpose |
|---|---|---|---|
| POST | `/owner/groups/:id/recovery-mandate` | `x0x owner groups recovery-mandate <GROUP_ID> --promoted <AGENT_ID>` | Owner-sign an `OwnerRecoveryMandateV1` for an `OwnerCertified` group whose admins are all revoked |

Body: `{ "promoted_agent_id": <hex agent ID> }`. Requires the durable API
token and a node that holds the owner's user key U (`~/.x0x/user.key` is
never auto-generated; `409` without it). The group's admission must be
`OwnerCertified(U)`.

The mandate names the group ID, the current head, each revoked
Admin-or-higher Active seat with the hashes of its verified Agent-subject
revocation records, and the promoted member with its committed certificate
digest. The daemon sends it to the promoted member over the direct-message
carrier, only when that member's current verified advert sets
`owner_recovery_v1`.

- `202 Accepted` — `{"ok": true, "group_id", "state":
  "waiting_for_recovery_member", "promoted_member", "mandate_id",
  "parent_head", "parent_revision", "revoked_admins": [...]}`. The state
  stays on the group's `admin_availability.owner_recovery.owner` until the
  promoted member commits.
- `409 Conflict` — `{"ok": false, "error": "recovery_not_needed" |
  "waiting_for_active_admin" | "recovery_member_ineligible" |
  "recovery_group_quarantined" | "recovery_head_mismatch", "group_id"}`.
  `waiting_for_active_admin` means the roster has no Active admin seat at
  all, so there is no revoked admin to replace.
- `403 Forbidden` — a session token, or `recovery_signer_not_owner` (the
  group's owner is not this node's user key).
- `404 Not Found` — the group is not known on this node.

## Owner profile and naming (ADR-0036)

| Method | Endpoint | CLI | Auth | Purpose |
|---|---|---|---|---|
| GET | `/profile` | `x0x profile` | bearer | Daemon-persisted self-profile names |
| PUT | `/profile` | `x0x profile set --display-name … --machine-name … --human-name …` | bearer | Partial update of the self-profile |
| GET | `/owner/agents` | `x0x owner agents` | bearer | Roster of agents certified by this owner (journal-backed) |

The profile is daemon state (`<data_dir>/profile.json`), not client state:
names survive GUI resets and are consistent across every client of the
daemon.

**GET /profile response** (all fields nullable):

```json
{"ok":true,"human_name":null,"display_name":"Alice","machine_name":"desk"}
```

**PUT /profile request** — every field optional; only present fields are
applied (partial update):

| Field | Type | Notes |
|---|---|---|
| `human_name` | string? | Owner's human name; feeds the agent card's `owner_name` |
| `display_name` | string? | This agent's display name; rides the next V3 announce as the signed self-name |
| `machine_name` | string? | Label for this machine |

Clearing a name is done with an **empty string** (`""`); JSON `null` and
omitted fields both mean "leave unchanged". A cleared display name keeps
publishing explicit no-name X0A4 beats so peers erase it.

**GET /owner/agents** answers `409` on an un-owned install. Each roster row:
`agent_id` (hex), `cert_not_after` (unix seconds, null = no expiry), `label`
(contact-store label), `self_name` (V3 announce name, when seen), `machine_id`
(last announced machine, if discovered), `is_local` (bool), `from_journal`
(bool — persisted issuance journal `owner-cert-journal.jsonl`, survives
restarts), `mode` (`"acp"` \| `"rider"`), `journal_label`, `revoked` (bool),
`placement` (nullable enrichment: `"pinned"`/`"roaming"` + epoch — null when
no owner-verified placement record is held; P enforcement fails open for such
agents). `mode` and `journal_label` come from the owner's last
`POST /owner/agents/issue` line for the agent in journal file order, not
from the certificate the row shows: a renewed or live-announced certificate
keeps a rider `"rider"` with its label; a later issuance in the other mode
changes it (#2158). Owner sync carries the mode and label (Tier-1 kind
0x06, SyncV1 protocol 4, #2182): an issuance on another owner device adds
a journal line here that states its mode and label and keeps the
certificate the row shows, so a rider re-issued as ACP elsewhere shows
`"acp"` here. When two owner devices state different modes, both end on
the issuance with the later `issued_at`, whatever order they sync in; in
the same second the Tier-1 tie-break decides (latest signing time, then
greatest writer machine). A re-issue on a device whose clock is behind
the issuance it replaces loses on every device. A peer on protocol 3 or 2 does not receive the mode, and
there a rider re-issued as ACP on another device stays `"rider"`.

## Home (ADR-0038)

| Method | Endpoint | CLI | Auth | Purpose |
|---|---|---|---|---|
| GET | `/home` | `x0x home` | bearer | Resolve the owner's Home space |
| POST | `/home/rename` | `x0x home rename <NAME>` | durable-owner (#446) | Rename the Home (admin-gated, sealed into the state chain) |
| POST | `/home/seat` | `x0x home seat <AGENT_ID>` | durable-owner | Mint an addressed invite for a named agent to join the canonical Home |

An owned install provisions one Home at first daemon start —
`Hidden + OwnerCertified(owner) + MlsEncrypted + MembersOnly/MembersOnly`,
named "Home" — subject to two conditions: both an owner user key and a
builder-issued agent certificate must be live (`OwnerCertified` admission
needs a certifiable founding member), and no other device of this owner may
have already advertised a Home. If one has, this device provisions nothing
and `GET /home` answers `state:"elsewhere"`. An absent register value means
"none advertised yet", not "none exists", so a first or un-synced device
still provisions, but not at once (#824). When the owner key and
certificate are live, owner sync is available and no pointer is known, startup
defers creating a fresh Home to a background task. The API stays up throughout,
and `GET /home` answers `state:"provisioning_pending"` until the task finishes.
The task re-runs provisioning, and yields to the pointer if one arrived, on the
first of:

- a committed record that names a canonical Home;
- a successful owner-sync session, but only on the device whose machine id is
  the lowest among the owner's enrolled machines (its *rank* is 0). A session
  that brought no pointer does not release other devices, so two fresh,
  mutually enrolled devices create one Home, not two. A pass that reaches no
  device never counts;
- `(rank + 1) × 90 s` after startup, where rank counts the enrolled machines
  with a lower machine id. A genuinely first or offline device (rank 0) gets
  its Home up to 90 s later.

Before creating, the daemon waits out any in-flight owner-sync session, holds
off new ones, and re-checks the pointer under the same gate that every pointer
writer takes, so a pointer that lands during the wait is honoured rather than
duplicated. To add an owner device without a duplicate Home, enroll it for
owner sync while it is pending: enroll its machine on an existing owner device,
install the owner key and certificate, restart it, then enroll the existing
device's machine on it (see *Device sync* below; peer trust must be `trusted`
both ways). The daemon's own owner-certified agent is the founding member
and **primary agent** — the owner speaks *through* an agent; there is no human
wire signer. Admission is cryptographic: joining requires an agent certificate
chaining to the owner's user key, re-checked at every state seal. An
uncertified holder of a valid invite is refused (`403`).

**GET /home response** (`404` with `no Home provisioned (un-owned install)` /
`no Home provisioned` otherwise):

A `state:"local"` response (the settled case):

```json
{
  "ok": true,
  "owner_user_id": "9f21bd…",
  "state": "local",
  "canonical_group_id": null,
  "group_id": "3277a3c3…",
  "name": "Home",
  "description": "Owner's personal space (auto-provisioned)",
  "human_name": "Alice",
  "primary_agent": {
    "agent_id": "414529…",
    "self_name": "Alice",
    "verified": false
  },
  "members": [
    {"agent_id":"414529…","role":"Admin","placement":"roaming","self_name":"Alice"}
  ],
  "duplicates": [],
  "warnings": {
    "no_roaming_agent": false,
    "primary_agent_unverified": true,
    "unretired_duplicate_home": false
  }
}
```

- `owner_user_id` is the Home's `OwnerCertified` admission axis — the value a
  joining device must pin (`x0x group join … --home --owner <owner_user_id>`).
- **There are four distinct `200` shapes**, keyed by `state`, plus two `404`s.
  `get_home` matches on `resolve_home` and calls `home_elsewhere_response`
  directly for the third:

  | `state` | When | Body |
  |---|---|---|
  | `"local"` | this device holds the canonical Home, or is uncontested | the full payload above; `canonical_group_id` is `null` |
  | `"adoption_pending"` | this device holds a Home that LOST the `("home")` election | the full payload above, `canonical_group_id` names the winner, **plus `next_step`** |
  | `"elsewhere"` | the owner's Home is on another device and this one is not a member | a **short** body — `ok`, `state`, `owner_user_id`, `canonical_group_id`, `local_group_id` (nullable), `detail`, **`next_step`** — and **no** `group_id`, `name`, `members`, `duplicates` or `warnings` |
  | `"provisioning_pending"` | #824: startup provisioning is waiting for owner sync (at most `(rank + 1) × 90 s`) before creating a Home; transient. To wait, hold `GET /events` open and read `GET /home` again on each `owner.synced` whose `registers` has `home`, on `resync`, and after a reconnect | the `elsewhere` short body with `canonical_group_id` and `local_group_id` both `null` and **no** `next_step` |

  `next_step` is present on both `adoption_pending` and `elsewhere`, and absent
  from `local` and `provisioning_pending`. `"elsewhere"` is a `200` rather than a `404` so another owner device
  is not misread as Home-less and does not provision a duplicate.

  The two `404`s are distinct: `no Home provisioned (un-owned install)` when no
  user key is loaded (checked before any resolution), and `no Home provisioned`
  for `HomeResolution::Unknown` — an owned install with no Home this device can
  see. Neither is the `elsewhere` case.

  `POST /home/seat`'s `409 reason` values (`adoption_pending`, `elsewhere`,
  `unknown`, `ambiguous_home`) are the **seat** endpoint's refusals, a separate surface from
  these `GET` shapes — do not read one as documentation of the other.
- `placement` per member: `"roaming"` | `"pinned"` (from Home metadata).
- `primary_agent.verified` is the fail-closed trust check that the primary's
  certificate chains to the owner (a committed certificate must be present);
  the GUI shows the owner chip only when true.
- `duplicates` is **read-only inventory** of other Home-shaped groups this
  device is seated in. Each entry is
  `{"group_id", "retirement": "manual_only", "evidence_against_deletion": [...]}`.
  Automatic retirement is not implemented, and an **empty
  `evidence_against_deletion` is not a safe-to-delete verdict** — a
  `safe_to_retire` field was deliberately removed because no sound emptiness
  proof exists. Never infer deletion from this list.
- `warnings.no_roaming_agent` — ADR-0038 invariant: Home should always
  contain ≥ 1 Roaming agent.
- `warnings.unretired_duplicate_home` — `duplicates` is non-empty.

**POST `/home/seat`** implements the owner-driven adoption decision recorded in
[ADR-0060](adr/0060-one-home-per-owner.md#adoption-eligibility--decided-2026-09-07-david-irvine).
It requires the durable API token; session and rider tokens receive `403` before
body extraction, with a matching handler-side check. The request is:

```json
{"agent_id":"<64 lowercase hex characters>"}
```

The target must not be this daemon's own agent. The daemon must be owned and
must hold the elected canonical Home locally; a losing or remote Home cannot
mint seats into its duplicate. The seat mints through the ordinary invite
authority (`POST /groups/:id/invite`), so a Home with more than 20
Active+Banned members gets a content-addressed v6 link (#646); the
20-placement cap still applies. A successful
`200` response has this shape:

```json
{
  "ok": true,
  "group_id": "<canonical Home group id>",
  "invite": "<signed addressed v4 or v6 invite link>",
  "intended_joiner": "<requested agent id>",
  "owner_user_id": "<Home OwnerCertified user id>",
  "join_hint": "x0x group join <invite> --home --owner <owner_user_id>",
  "seated": false,
  "note": "an invite was minted; the device is NOT seated until it redeems the invite via the join path"
}
```

`400` covers a malformed or self-targeting `agent_id`; `404` means an un-owned
install with no loaded owner key. An owned install with unresolved Home state
returns `409 unknown`, not `404`. `409` includes typed `reason` values
`adoption_pending`, `elsewhere`, `unknown`, or `ambiguous_home`, with a nullable
`canonical_group_id`. `ambiguous_home` (#824) means this device is seated in
more than one Home-shaped group (`GET /home` lists the others in `duplicates`)
and the canonical `("home")` pointer is unknown or does not name the group the
seat would mint into; the seat mints nothing rather than guess, and succeeds
once owner sync delivers a pointer naming a Home this device holds. The guard is
local: it never mints against an ambiguous or non-canonical view this device
knows about. It is not a distributed invariant, because a second Home that
arrives after the duplicate scan and before the invite is written is not fenced. The underlying invite authority can additionally return
its documented errors, including `409 owner_key_unavailable`, `413
invite_too_large`, `429 invite_cap_reached`, and persistence failures. A
successful call is **not idempotent**: it records a new single-use invite and
consumes a live-invite slot. It does not deliver or redeem the invite, change
membership, prove the target is online, or prove adoption completed; the named
agent must redeem it through the pinned Home join shown in `join_hint`.

**POST /home/rename** takes `{"name": "…"}`; it is a convenience wrapper over
`PATCH /groups/:id` (admin-gated, sealed, persisted). Rename works once
`x0x home` shows `state: local`. Errors: `404` un-owned / no Home (while
startup Home provisioning is waiting for owner sync and `GET /home` reports
`state: "provisioning_pending"`, the `404` body carries additive
`"reason": "provisioning_pending"` and `"hint"` fields, and the `x0x` CLI
prints a `next:` hint stating that rename works once `x0x home` shows
`state: local`); `409` admin-gate failures. Requires the **durable-owner** token
(#446) — and `PATCH /groups/:id` **and** `PATCH /groups/:id/policy` require
it too when the target carries Home metadata. Home is identified by metadata
presence, NEVER by its current policy axes, so a session cannot
policy-flip around the rename gate. Ordinary groups keep the bearer
PATCH paths.

**#449 status (ADR-0060).** The owner's Home is the winner of the Tier-1
`("home")` register, not a per-install artifact. `effective_canonical_home`
reads that register and `resolve_home` classifies this device as `Local`,
`AdoptionPending { local, canonical }`, `Elsewhere { canonical }` or `Unknown`;
`GET /home` surfaces the first two as `state` plus `canonical_group_id`. A
device that still holds a losing Home keeps using it until the owner seats it.
Moving a device is the owner-driven `POST /home/seat` act above — never
inferred, and never a rule acting on hosting mode. **#449 remains open**: it
closes only once the seating command is shipped, reviewed and runtime-accepted.
No multi-device convergence or roster-merge claim is made.

**Another owner device joining (#447).** A single explicit
`POST /announce` with body `{"include_user_identity":true,"human_consent":true}`
on the joining device is sufficient — a bodyless announce publishes the
anonymous certificate digest, which the owner can never resolve. That announce
publicly and persistently publishes the `user_id`→agent link on a public topic;
the consent is durable (#1107) and survives restarts (`x0x announce --withdraw-consent`
stops further announces, but cannot erase earlier broadcasts). A join that
arrives before the certificate is visible is retained in a typed `pending`
state (`retain_pending_owner_cert_join`) and retried when the evidence lands
(`retry_pending_owner_cert_joins`), rather than wedging. There is no
delete-and-rejoin step, and no waiting for a second announce beat. A pending
join is in-memory only: if the joining daemon restarts before it observes its
own `MemberAdded`, mint a fresh invite rather than replaying the link.

## Device sync (ADR-0041, Tier 1)

| Method | Endpoint | CLI | Auth | Purpose |
|---|---|---|---|---|
| GET | `/sync/devices` | `x0x sync devices` | bearer | Owner device set + last-sync status |
| POST | `/sync/devices/enroll` | `x0x sync enroll` | durable-owner (#446) | Owner-key-sign a DeviceEnrollment for a machine |
| DELETE | `/sync/devices/:machine_id` | `x0x sync revoke <MACHINE_ID>` | durable-owner (#446) | Remove a machine from the device set |
| GET | `/owner/machines` | `x0x owner machines` | owner (riders denied) | M1 machine census: enrolled devices + last-sync status + this machine's version/policy digest (#1383) |
| POST | `/owner/devices/:machine_id/lose` | `x0x owner lose-device <MACHINE_ID>` | durable-owner | Lost-device action; see [Lost device](#lost-device) |

All five answer `409` when no owner identity is configured. Sync replicates
owner state **owner-to-owner only** — Tier 1: profile/names, the Home
pointer, the issuance journal and the owner device set (#1107). Group
history, DMs, and exec data never replicate, and no third party receives the state. Inbound SyncV1 streams
are refused at the enrollment gate unless the enrollment signature and
currency (expiry) verify — corrupt, foreign-key, or stale enrollments never
open the sync gate; non-enrolled machines are refused at stream accept.

**GET /sync/devices response:**

```json
{
  "ok": true,
  "owner_user_id": "02492c…",
  "this_machine_id": "e55130…",
  "devices": [
    {"machine_id":"e55130…","enrolled_at_ms":1788090728080,
     "expires_at_ms":null,"last_session_ms":null,"last_session_ok":null,
     "is_this_machine":true,"record_source":"local",
     "record_writer_machine_id":"e55130…"}
  ]
}
```

`record_source` (#1107) says where the device's synced enrollment record
(Tier-1 kind 0x05) came from: `"local"` when this machine wrote it,
`"synced"` when another owner device wrote it (`record_writer_machine_id`
names that device), and `null` when no record holds this enrollment yet (the
next sync pass writes it).

When `last_session_ok` is `false`, each device entry may include the optional
additive field `last_session_error_class` (omitted when none or when
`last_session_ok` is `true` / `null`), distinguishing `"hello_owner_mismatch"`
(peer `Hello` carried a different `UserId`) from `"record_owner_mismatch"`
(inbound record failed `verify_owner`).

**POST /sync/devices/enroll** request — `machine_id` optional (64-hex;
omitted = enroll THIS machine), `ttl_secs` optional (bounds the enrollment's
lifetime; omitted = until deleted). Response: `machine_id`, `enrolled_at_ms`,
`expires_at_ms` (null = no expiry), `device_count`. A persistence failure is a
`500` — success is never reported on a swallowed write. A `409
enrollment_tombstoned` means the machine has an unenroll tombstone at or after
this enrollment's `enrolled_at_ms` (it was deleted after being enrolled, or
the enrollment is a restore/replay): re-enroll with a freshly issued
enrollment whose `enrolled_at_ms` is strictly later than the delete time.

**GET /owner/machines (#1383, M1 census)** — the owner's machine census over
owner-sync. One row per enrolled device with its last-sync status; the local
daemon's version and `version_policy_digest` (see
[Upgrade](#upgrade)) ride in `this_machine`. Riders are denied on every
`/owner/*` route; `409` when no owner identity is configured. Remote rows
carry no version fields in v1 — per-machine digests arrive only with a later
approved announcement change (local-only surface by David's 20 Oct 2026
ruling).

```json
{
  "ok": true,
  "owner_user_id": "02492c…",
  "this_machine": {
    "machine_id": "e55130…",
    "version": "0.48.1",
    "version_policy_digest": "9f86d0…"
  },
  "machines": [
    {"machine_id":"e55130…","enrolled_at_ms":1788090728080,
     "expires_at_ms":null,"last_session_ms":null,"last_session_ok":null,
     "is_this_machine":true}
  ]
}
```

**Pairing a new machine into the set.** A daemon dials sync only to machines in
*its own* enrolled set (minus itself), and the receiving side accepts a `SyncV1`
stream only from a machine *it* has enrolled. To link a new machine into your
owner device set, pair it once with **any one** already-linked machine: run
`enroll` (`POST /sync/devices/enroll` / `x0x sync enroll <MACHINE_ID>`) on the
new machine naming that existing machine, and on that existing machine naming
the new machine. No pairwise steps are needed across the rest of your set: once
that first session completes, enrollments and removals propagate automatically
through owner sync (Tier-1 kind 0x05, SyncV1 protocol 3, #1107) — a machine
enrolled or removed from any one linked machine is enrolled or removed on every
other owner device that syncs with it (run nothing on your other existing
machines). A peer on protocol 2 does not receive them. The hosting mode and
label of an owner issuance sync as Tier-1 kind 0x06 (SyncV1 protocol 4, #2182);
a peer on protocol 3 or 2 does not receive them.

**Admission and trust (no manual `trust set` required).** Owner sync (`SyncV1`)
does **not** require `x0x trust set <agent_id> trusted` (#1040, #1107). A
`SyncV1` stream runs in either direction on the verified owner enrollment
(`OwnerSyncStore::is_enrolled`) plus the mutual owner-key possession proof —
both when no agent is known on the peer machine yet (#1040) and when its known
agents lack contact trust (`Unknown` / `AcceptWithFlag`, e.g. after an
anonymous restart, #1107) or a connect ACL entry. Explicit denials (`Blocked`,
machine-pin mismatch, revocation or a pending revocation resync hold, an
expired cached certificate, or dead pairings) still refuse the stream. The
connect ACL still decides every other stream from the peer. Same-owner DM acceptance (`OwnerTrust`) likewise needs no manual
`trust set`: it evaluates automatically to `Accept` once the recipient holds
both the sender machine's current enrollment (spread by owner sync) **and** a
verified, unexpired owner-signed `AgentCertificate` for that agent bound to
that machine. Enrollment alone is not enough because Tier 1 syncs issuance
digests rather than certificate bytes; until the recipient holds the sender's
certificate, `POST /direct/send` returns `403 recipient_rejected`
(`reject_unverified_sender`). Run a consented identity announce once on the new
machine (`x0x announce --include-user --consent` / `POST /announce` with
`{"include_user_identity":true,"human_consent":true}`) so other machines
receive its certificate — **warning:** this publicly and persistently publishes
your `user_id` and its link to that machine's agent on a public topic, and
`x0x announce --withdraw-consent` stops further announces without erasing
earlier broadcasts. The private alternative (no network disclosure, but per
machine and does not scale) is `x0x trust set <agent_id> trusted` on each
receiving machine.

**What Tier 1 actually applies today:** profile/names converge; the Home
pointer is synced **and applied** — `OwnerSyncStore::canonical_home()` feeds
`effective_canonical_home`, so a device holding a losing Home reports
`state:"adoption_pending"` against `canonical_group_id`. Applying the pointer
is not adoption and not a roster merge: a device changes Home only through the
owner-driven `POST /home/seat` + pinned join (#449, ADR-0060); sub-agent
issuance journal lines are
synced as the issuance fact (digest + time), and the `mode` and `label` of an
owner issuance sync as their own kind (0x06, protocol 4, #2182); **no
certificate bytes travel Tier 1** (Tier-3 boundary), so a synced roster row
is not itself mint-capable for riders.

**DELETE /sync/devices/:machine_id** — the *next* inbound stream from that
machine is refused, and a live session from it stops at its next admission
re-check (phase or page boundary, or before its commit — #1055). The DELETE
also writes a durable unenroll tombstone (persisted in
`<data_dir>/sync/unenroll_tombstones.json`, a versioned envelope) — including
on the `404` (not enrolled) path — that refuses any later enroll, restore or
replay whose `enrolled_at_ms` is at or before the delete time; re-enrolling
requires a freshly issued enrollment with a strictly later `enrolled_at_ms`.
A corrupt tombstone file or an unknown envelope version fails the daemon
load closed — never a silent fallback to an empty tombstone store. `404` when
the machine is not enrolled; `400` for a malformed id — but the owner gate
runs FIRST: on a daemon with no owner identity the DELETE answers `409 no
owner identity configured` regardless of the id's shape.

## Placement and agent key-move (ADR-0043)

| Method | Endpoint | CLI | Auth | Purpose |
|---|---|---|---|---|
| POST | `/agent/move` | `x0x move authorize` | durable-owner | Owner-authorize a move (chains `MoveAuthorization`; source seals when run there) |
| POST | `/agent/move/export` | `x0x move export` | durable-owner | Source machine seals the export envelope + `ExportReceipt` |
| POST | `/agent/move/import` | `x0x move import` | durable-owner | Target machine imports a transfer bundle (unwrap + store + receipt) |
| POST | `/agent/move/activate` | `x0x move activate` | durable-owner | Owner commits a move (`ActivationBundle` on the activation topic) |
| POST | `/agent/move/abort` | `x0x move abort` | durable-owner | Roll back a pre-activation move (epoch burned) |
| POST | `/agent/move/retire` | `x0x move retire` | durable-owner | Source retires after activation (delete key + receipt) |
| GET | `/agent/moves` | `x0x move list` | durable-owner | Move-log view + derived state (`?agent_id=` filters) |
| GET | `/owner/placement` | `x0x owner placement` | durable-owner | Derived placement ledger (lazy mint + ≥1-Roaming Home invariant) |
| GET | `/owner/agents/:id/placement` | `x0x owner agents placement <AGENT_ID>` | durable-owner | One agent's placement record |

**The roaming-move ceremony is experimental and OFF by default** — every
`/agent/move*` endpoint answers **501** with an explanatory body until the
daemon config sets `[key_move] ceremony_enabled = true`. Shipped posture:
no move can occur; every roster agent stays **Pinned** at its mint machine —
except the local agent itself, which the lazy mint deliberately records as
**Roaming** (epoch 0, inert without the ceremony) to satisfy the ADR-0038
≥-1-Roaming Home invariant. Placement *records* and their enforcement gates
(identity ingest, DM inbox, forward, connect-send) are live.

**`POST /agent/move` body** (`MoveAuthorizeRequest`):

```json
{
  "agent_id": "<64-hex agent id>",
  "to_machine": "<64-hex machine id>",
  "placement": "roaming"
}
```

For `"pinned"` the body instead carries `"pin": "<64-hex machine id>"`
(required — and it must equal `to_machine`). `pin` must be ABSENT for
`"roaming"`. The JSON extractor runs *before* the ceremony gate, so a body
with missing or mistyped fields answers a plain-text **422** (invalid JSON
syntax 400, missing `Content-Type: application/json` 415) — only a
well-formed body reaches the **501**. With the ceremony enabled the handler
then answers `403` for a session token; `409` when there is no owner key /
no mint / a move is already in flight / **or a well-formed pinned placement
has `pin != to_machine`** (the equality is enforced inside
`move_authorize`, whose errors map to `409` with
`move authorization rejected: …`); and `400` on malformed ids or an
unparseable placement (unknown `placement` kind, `"pinned"` without a
`pin`, or `"roaming"` sent WITH a `pin`).

Owned agents are `Pinned(MachineId)` or `Roaming` in an owner-signed
placement ledger. **Binding revocation** is the permanent tombstone form of
`POST /identity/revoke`: send **both** `agent_id` and `machine_id` (32-byte
hex each) **plus** `move_epoch` (u64, orders the tombstone against placement
records). CLI (all three flags together):
`x0x identity revoke --agent-id <hex> --machine-id <hex> --move-epoch <N>`.
Durable-owner only — a session token answers `403`; a missing
`move_epoch` answers `400`. The one-id form, also durable-owner only,
supports only this daemon's own agent or own machine; see
[Key revocation](#key-revocation).

Revoking the daemon's OWN agent binding (#797) resolves the certificate
from the identity dir (`agent.cert`) when it was issued by the loaded
owner user key — the discovery cache never contains the local agent and
self-issuance keeps the journal lean. **Warning:** the tombstone is
grow-only and never expires. Pointing it at the LOCAL machine
(`machine_id` = this daemon's) permanently bars this daemon's agent from
signing here until the owner re-issues its certificate; the daemon logs
a `warn` when that case is taken — it is a legitimate retirement action,
but never a silent one.

`GET /owner/placement` lazily mints epoch-0 records on first read and
returns `owner_user_id`, `minted_now`, `roaming_count`, `home_invariant_ok`
(≥ 1 Roaming agent), and `placements[]` (`agent_id`, `kind`
`"roaming"|"pinned"`, `pinned_machine`, `epoch`, `issued_at`, `digest`).
`GET /agent/moves` returns per-agent `records[]` (kind + hash) and a
`derived` fold: `custodian`, `phase` (`idle|mid_move|retire_pending`),
`retired_bindings`, `placement`, and this-machine flags `holds_key`,
`may_sign`, `quiesced`, `quarantined`.

Move-ceremony errors: `403` non-durable token; `409` no owner key / no mint /
a move already in flight / activation-coherence refusal; `400` malformed ids
or an illegal placement; `501` ceremony disabled.

## Network

| Method | Endpoint | CLI | Purpose |
|---|---|---|---|
| GET | `/peers` | `x0x peers` | Connected gossip peers. Each peer has `id` and `link` (`healthy`, or `degraded` when that peer is in the health refresher's stored one-sided set, #1419). One direction on that peer is at least 60 s old and the other is at most 10 s old, or both directions are at least 60 s old while another peer has traffic and the liveness probe fails. A quiet peer answers the probe and stays `healthy`; a confirmed peer stays `degraded` until it recovers. |
| GET | `/presence` | `x0x presence` | Presence view of online agents |
| GET | `/presence/online` | `x0x presence online` | Online agents (network-view trust filter) |
| GET | `/presence/foaf` | `x0x presence foaf` | Friends-of-friends discovery walk (`?ttl=<hops>`, default 3; social-view trust filter) |
| GET | `/presence/status/:id` | `x0x presence status <agent_id>` | One agent's presence status (local cache) |
| GET | `/presence/find/:id` | `x0x presence find <agent_id>` | Find a specific agent by ID via FOAF random walk |
| GET | `/presence/events` | `x0x presence events` | Server-Sent Events stream of presence online/offline and machine-removed events |
| GET | `/network/status` | `x0x network status` | NAT and connectivity diagnostics. Carries `seed_links` once the seed-link check has run (see below) |
| GET | `/network/bootstrap-cache` | `x0x network cache` | Bootstrap cache stats |
| GET | `/peers/:peer_id/health` | `x0x peer health <peer_id>` | Connection health snapshot for a peer |
| POST | `/peers/:peer_id/probe` | `x0x peer probe <peer_id>` | Active `probe_peer` liveness + RTT check. `200` `{"ok":true,"rtt_ms","rtt_us","source","timeout_ms"}`. `source: "probe"`: the RTTs are measured. `source: "recent_activity"`: recent traffic already proved the peer live, no probe was sent, and `rtt_ms` and `rtt_us` are `null` (#2659) |
| GET | `/peers/events` | `x0x peer events` | SSE stream of peer lifecycle events |

### `/network/status` `seed_links`

The node checks its bootstrap seed links every 15 s (#2892). `seed_links` is
what the last check saw. It is absent before the first check and when no seeds
are configured.

```json
"seed_links": {
  "connected_seeds": 2,
  "non_seed_peers": 17,
  "seeds": [
    { "peer_id": "3d515950…", "keep_reason": "relay_session" },
    { "peer_id": "d52e23d0…", "keep_reason": "shed_recently" }
  ]
}
```

- `connected_seeds`: seed links open after the check.
- `non_seed_peers`: admitted peers that are not seeds.
- `kept_all_reason`: present only on a seed, which keeps every seed link:
  `compiled_in_seed` or `listens_on_seed_address`.
- `seeds[].peer_id`: the seed's peer ID, as the full 64-character hex string.
- `seeds[].keep_reason`: why the link stays open. Absent when the node can
  close it under one of the rules below.
  - `operator_pinned`: the seed is in `pinned_bootstrap_peers`.
  - `relay_host`: the seed hosts this node's relay address. If another link to
    the same host carries the relay session, this link is a duplicate and can
    still close.
  - `relay_session`: the link carries a relay session. ant-quic never clears
    this mark on a connection, so it can stay after the relay is gone.
  - `shed_recently`: the node closed this link in the last 30 min and it came
    back. While it is connected, ant-quic can use it as a coordinator again.
    Not shown for a link closed as a duplicate if the node lost every link to
    that host before this one came back.
  - `last_seed_link`: the node always keeps one seed link.
  - `compiled_in_seed` or `listens_on_seed_address`: as `kept_all_reason`.

A node that is not a seed closes at most one seed link per check, for one of
two reasons:

- **Duplicate link to one host.** A seed host listens on ports 443 and 5483, and
  each port has its own peer ID. When the node holds more than one link to the
  same host, it closes the extra link at the next check, whatever
  `non_seed_peers` is. It prefers to keep an admitted link, then port 443. If
  the port 443 link is not admitted yet, the node waits up to 30 s before it
  closes one of a pair.
- **Enough other peers.** After the node has held at least 6 `non_seed_peers`
  for 60 s, it closes seed links that have no `keep_reason`, down to one.

### `/network/bootstrap-cache` response

```json
{
  "ok": true,
  "connection_count": 12,
  "connected_peers": ["PeerId(ab12…)"],
  "cache_enabled": true,
  "total_peers": 48,
  "verified_direct_peers": 6,
  "relay_peers": 4,
  "coordinator_peers": 3,
  "dual_stack_relay_peers": 2,
  "ipv4_peers": 40,
  "ipv6_peers": 15,
  "dual_stack_peers": 12,
  "untested_peers": 20,
  "average_quality": 0.654
}
```

- `cache_enabled` — `false` when no bootstrap cache is configured; remaining
  fields are absent.
- `total_peers` — rows in the cache.
- `verified_direct_peers` — peers classified as verified `Tried` in the
  bootstrap cache (`is_verified_tried()`, i.e. proven by direct reachability or
  a verified direct connection).
- `relay_peers` / `coordinator_peers` — peers whose capabilities include relay
  or coordination support.
- `dual_stack_relay_peers` — relay peers that have both an IPv4 and an IPv6
  address.
- `ipv4_peers` / `ipv6_peers` — peers having at least one v4 / v6 address.
  Dual-stack peers appear in both counts.
- `dual_stack_peers` — peers with at least one address in each family.
- `untested_peers` — peers with zero successes and zero failures.
- `average_quality` — mean `quality_score` across all rows (rounded to 3
  decimal places).

Optional transport tuning under `[network]` in the daemon TOML (`max_upload_mbps`,
`site_max_upload_mbps`, `site_min_peers`, `site_observed_ip`, `relay_forward_mode`, `auto_migrate`,
`standby_relay_failover`, `nat64_synthesis`, `keep_alive_policy`,
`auto_promote_public`, `force_advertise_public`, `resume_detect_jump_secs`,
`interface_poll_secs`, and `resume_sweep_cooldown_secs`) is documented in
[docs/nat-traversal-strategy.md](nat-traversal-strategy.md) and
[docs/skill/operations.md](skill/operations.md). `resume_detect_jump_secs`
(default `15`, `0` disables) sets the wall-vs-monotonic clock jump threshold in
seconds for host sleep/wake detection, `interface_poll_secs` (default `5`,
`0` disables) sets the poll interval in seconds for local interface, external
IP, and sleep/wake checks, and `resume_sweep_cooldown_secs` (default `60`, `0`
disables) sets the minimum cooldown in seconds between non-sleep resume sweeps.

## Gossip messaging

| Method | Endpoint | CLI | Purpose |
|---|---|---|---|
| POST | `/publish` | `x0x publish <topic> <payload>` | Publish a base64 payload to a topic |
| POST | `/subscribe` | `x0x subscribe <topic> [--publishers <trusted-only\|anyone>]` | Create a topic subscription. Optional body field `publishers`: `trusted_only` (default) delivers only trusted publishers; `anyone` delivers every verified publisher that is not blocked or revoked (#2473). The response includes `"publishers"` |
| DELETE | `/subscribe/:id` | `x0x unsubscribe <id>` | Remove a subscription |
| GET | `/events` | `x0x events [--backfill <N>]` | SSE stream of subscribed gossip messages, live pending DM requests (`direct.request`), live group join requests (`group.join_request`), granted-store invalidations (`grant.data_changed`, durable owner token only), and group lifecycle events (`group.join_status`, `group.keys_ready`, `group.epoch_changed`, `group.join_request_outcome`, `group.member_changed`, `group.updated`). Owner-only (riders rejected `403`) |

### Publish request body

```json
{
  "topic": "updates",
  "payload": "aGVsbG8="
}
```

### Trusted publishers on topic subscriptions (#2473)

Agent-facing topic subscriptions deliver messages from trusted publishers
only by default: this daemon itself, `Trusted` contacts, agents of the same
owner, and holders of an active DM share grant. A local DM-allow record does
not make an agent a trusted publisher. Strangers, `Known` contacts,
and unverified messages are dropped before they reach the SSE `/events`
stream, the WebSocket session, the history rows a REST subscription records,
WebSocket history backfill, or a webhook `topic:` source. Blocked and revoked
senders stay refused as before.

- `POST /subscribe {"topic": "updates", "publishers": "anyone"}` opts that
  subscription out. `publishers` omitted means `trusted_only`.
- `x0x subscribe <topic> --publishers anyone` (also accepts `trusted-only`
  and `trusted_only`).
- WebSocket `subscribe` accepts `"publishers": "anyone"` for that session
  only, on live `message` frames and history backfill. Two sessions on the
  same topic can use different policies. The bundled GUI subscribes with
  `anyone`, so space chat shows every member.
- `[[notify.webhook]]` accepts `topic_publishers = "anyone"` to opt that
  webhook's `topic:` sources out. `dm`, `mention` and `group:` events are
  not affected.
- Internal subscriptions made through the SDK `Agent::subscribe` (release
  and upgrade topics, group discovery and metadata, public group messages,
  identity announcements, the DM bus) are not filtered.

### `/events` SSE message shape

Each gossip message arrives as an envelope with the fields nested under
`data` (unlike the flat WebSocket `message` frame):

```json
{
  "type": "message",
  "data": {
    "subscription_id": "8daec1f568bc0a54",
    "topic": "updates",
    "payload": "aGVsbG8=",
    "sender": "8a3f...",
    "verified": true,
    "trust_level": "known",
    "received_at": 1798645440123,
    "received_at_utc": "2026-12-30T15:44:00.123Z"
  }
}
```

`/events` also pushes owner-only request notifications and supports `?backfill=N` (`x0x events --backfill <N>`):

- `event: direct.request` — `{"type":"direct.request","data":{...}}` carrying a `DmRequestSummary` whenever a pending DM request is stored in `dm_requests.db`, plus local `direct.request.accepted` and `direct.request.dropped` outcome events when `POST /direct/requests/:id/accept` or `DELETE /direct/requests/:id` settles a queued request.
- `event: direct_send.delivered` / `direct_send.failed` / `direct_send.cancelled` / `direct_send.expired` — terminal receipt transitions for durable direct sends (carrying identifiers and, except on `direct_send.expired`, `payload_digest`; never payload bytes).
- `event: group.join_request` — `{"type":"group.join_request","data":{"request_id", "group_id", "group_name", "requester_agent_id", "requester_user_id", "requested_role", "message", "created_at", "status"}}` for groups this daemon administers. Home and `OwnerCertified` group join requests require the **durable owner token** and are hidden from browser session tokens.
- `event: grant.data_changed` — `{"type":"grant.data_changed","data":{"grant_id", "agent_id", "group_id", "store_id", "revision", "received_at", "received_at_utc"}}` when a granted agent pushes a verified invalidation notice for an active received `ShareCap::Data` grant. Only the **durable owner token** sees it: session tokens cannot use `/grants/data/*` (no keys or values; re-read `/grants/data/:agent/:group/:store` on notification).
- `?backfill=N` replays up to `N` oldest-first pending `direct.request`, `group.join_request`, and retained active `grant.data_changed` events, deduplicating against live taps, and then emits `event: live` (`{"type":"live","data":{}}`) before switching to live events.
- `event: resync` — `{"type":"resync","stream":"direct.request"}` when the `dm_requests` broadcast receiver lags (reconcile via `GET /direct/requests`), and one frame each for `"direct.request"` (a lost `direct.request.accepted` / `direct.request.dropped`), `"group.join_request"`, `"direct_send"`, `"group.lifecycle"`, `"broadcast"` (any other event; see [What to re-read on `resync`](#what-to-re-read-on-resync)) and, for the durable owner token only, `"grant.data_changed"` when the daemon broadcast receiver lags. A lone `"identity.revoked"` resync means that `identity.revoked` or `grant.revoked` events were lost inside the daemon: read `GET /identity/revocations`. The `grant.data_changed` resync is also sent when this daemon had to drop or could not yet verify inbound notices. Reconcile via `GET /direct/requests`, `GET /groups/:id/requests`, `GET /direct/receipts/:logical_id`, `/grants/data/:agent/:group/:store`, or `?backfill=N`; for `group.lifecycle`, which has no backfill, read `GET /groups/:id`, `GET /groups/:id/members` and `GET /groups/:id/join-status`. For the durable owner token only, after a daemon broadcast lag the stream also sends the current `system.revocation_status` if it differs from the last one sent; other missed events, including `identity.revoked`, are not replayed. Treat any `resync` as a sign that `presence.*`, `owner.synced` and `group.discovered` events may also be lost: re-read `GET /agents/discovered`, `GET /machines/discovered`, the owner registers and the group directory. For a client with the durable owner token, a daemon broadcast lag also sends `{"type":"resync","stream":"a2a"}` and then replays the `a2a.push` events that the client missed; `a2a.stream` frames may be missing (use `tasks/resubscribe`).

`/events` and `/ws` also carry A2A-over-x0x frames from verified, trusted peers (durable owner token required; on `/ws/direct`, also requires `?include_protocol=true`).
On `/ws` the frame is `{"type":"<event>","data":{...}}` with the same `data`:

- `event: a2a.stream` — `{"sender", "corr_id", "task_id", "seq", "jsonrpc"}`, only for a stream that this daemon requested through `POST /direct/send` or the `/ws` `send_direct` command (`"stream": true` envelope). Frames arrive in network order: sequence and dedupe by `seq`. The daemon answers frames of any other stream, including one requested before a daemon restart, with a `stream-cancel`; use `tasks/resubscribe` to continue.
- `event: a2a.stream_end` — same fields; ends the stream. The daemon tracks at most 1,024 streams. Beyond that it ends the least recently active one with a local `a2a.stream_end` whose `seq` is `null` and whose `jsonrpc` holds an `error`.
- `event: a2a.push` — `{"sender", "corr_id", "task_id", "epoch", "seq", "event", "token", "timestamp", "delivery_id"}`, signature, freshness and replay already checked. The peer need not have been configured: check `sender` and `token` before acting on it.
  The daemon keeps the last push of each `(sender, task_id)` in memory (at most 512 tasks and 32 MiB) and replays it to every durable-owner client that attaches to `/events`, `/ws` or `/ws/direct` (on `/ws/direct`, only with `?include_protocol=true`). On `/events`, `?backfill=N` limits this to the newest `N` (`0` for none). On `/ws` and `/ws/direct`, `?backfill=N` does not limit it, and these frames can arrive before or after `live`. Dedupe on `(sender, task_id, epoch, seq)`. `delivery_id` is a local counter that restarts with the daemon.

For a browser session token, `/events` applies the `/ws`
[session-token rules](#forwarded-broadcast-events) to live events: `rider:*`,
`owner.*`, `identity.*` and `grant.*` are withheld, and `kv:*`, `task:*` and
`group.*` events are checked by group. As on `/ws`, a session token receives
`system.health_verdict`, `system.upgrade_state`, `system.report_received` and
`system.network_resume`. Any other `system.*` event is withheld, including the
`system.revocation_status` sent on connect and after a lag.

#### Group lifecycle events

`/events` pushes six `group.*` lifecycle events, each as
`{"type":"<event>","data":{...}}`. `/ws` and `/ws/direct` send the same events
in the same shape. They are not sent on `/rider/events`, and `?backfill=N` does
not replay them. `group_id` is the stable group id; on raw MLS events
(`secure_plane: "mls"`) it is the MLS group id.

| `event:` name | `data` fields | Sent when |
|---|---|---|
| `group.join_status` | `group_id`, `mls_group_id`, `join_state`, `membership_state`, `keys_state`, `pending_cause`, `last_join_outcome` | This daemon's own join status changes. The states are those of `GET /groups/:id/join-status?effective_keys=true`; `local_wait` is not included. A completed join reads `join_state: "idle"`, `membership_state: "active"` and `keys_state: "ready"` or `"not_applicable"` |
| `group.keys_ready` | `group_id`, `mls_group_id`, `secure_plane` (`treekem`, `gss` or `mls`), `secret_epoch`, `keys_state` (`ready`) | This daemon gets usable keys for the group |
| `group.epoch_changed` | `group_id`, `secure_plane`, `secret_epoch`, `keys_state` (`ready` or `awaiting_keys`) | The group's secret epoch changes |
| `group.join_request_outcome` | `group_id`, `mls_group_id`, `request_id`, `outcome` (`approved`, `rejected` or `refused`), `reason`, `retryable` | This daemon's own join request is resolved. `reason` is non-null only for `refused` |
| `group.member_changed` | `group_id`, `action` (`added`, `removed`, `banned`, `unbanned`, `role_changed` or `reseated`), `agent_id`, `state_revision`, `roster_revision`, `role?`, `old_role?`, `origin?`, `invite_id?`, `inviter?` | A member's seat or role changes. `origin: "invite"`, `invite_id` (a BLAKE3 hash, never the invite secret) and `inviter` are present when an invite caused the add |
| `group.updated` | `group_id`, `kind`, `state_revision`, and by `kind`: `metadata` has `name`, `description`; `policy` has `policy`, `policy_revision`; `withdrawn` has `withdrawn`; `quarantined` and `quarantine_cleared` have `fork_quarantined`; `forgotten` has `forgotten`, `local_only` | Group metadata, policy, withdrawal, fork quarantine, or local non-member forget changes (durable-token streams and webhooks receive `forgotten`; session streams do not) |

The durable owner token receives every event. For a browser session token
`/events`, `/ws` and `/ws/direct` apply the read rules of the matching `GET
/groups/*` routes: events it may not read are dropped, except
`group.join_status` and `group.member_changed` for this daemon's own seat.
Outcomes of join requests to Home and `OwnerCertified` groups are dropped, and
`origin`, `invite_id` and `inviter` are removed for Home and `OwnerCertified`
groups. Raw MLS events are not sent to session tokens.

### `local:` topics (same-daemon IPC)

Topics whose name starts with `local:` (e.g. `local:my-app/events`) are
never gossipped: messages are delivered only to subscribers attached to
the same `x0xd` instance — they never enter the PlumTree EAGER set or
IHAVE digests. All primitives work unchanged (`/publish`, `/subscribe`,
`/events`, WebSocket subscribe, bearer-token auth). Use them as a local
pub/sub substrate for multi-process applications sharing one daemon,
without leaking events to the mesh.

## Discovery

| Method | Endpoint | CLI | Purpose |
|---|---|---|---|
| GET | `/agents/discovered` | `x0x agents list` | List discovered agents |
| GET | `/agents/discovered/:agent_id` | `x0x agents get <agent_id>` | Get one discovered agent |
| GET | `/agents/:agent_id/machine` | `x0x agents machine <agent_id>` | Resolve an agent to its current machine endpoint |
| GET | `/machines/discovered` | `x0x machines discovered` | List discovered machine endpoints |
| GET | `/machines/discovered/:machine_id` | `x0x machines get <machine_id>` | Get one discovered machine endpoint |
| POST | `/agents/find/:agent_id` | `x0x agents find <agent_id>` | Actively look up an agent |
| GET | `/agents/reachability/:agent_id` | `x0x agents reachability <agent_id>` | Reachability heuristics |
| GET | `/users/:user_id/agents` | `x0x agents by-user <user_id>` | List agents linked to a user |
| GET | `/users/:user_id/machines` | `x0x machines by-user <user_id>` | List machine endpoints linked to a user |

Query params:
- `/agents/discovered?unfiltered=true`
- `/agents/discovered/:agent_id?wait=true`
- `/agents/discovered/:agent_id?wait_secs=<N>`
- `/machines/discovered?unfiltered=true`
- `/machines/discovered/:machine_id?wait=true`

`wait` is a **boolean** (fixed 10 s reactive discovery window when `true`; a
daemon with no gossip runtime answers at once with an error);
`wait_secs` accepts an optional bounded integer window in seconds (`1..=300`,
or `0` for immediate cache check without waiting; `x0x agents get <agent_id> --wait-secs <SECS>`).
A value above 300 is clamped to 300, not refused. `wait_secs` takes precedence
over `wait`: `wait_secs=0` with `wait=true` does not wait.

Each agent entry carries `user_id` (64-hex, or `null`) and, when the agent's
`AgentCertificate` has an expiry, `cert_not_after`: the certificate's
`not_after` as an integer in **Unix seconds** (not milliseconds). The field is
left out when there is no certificate or the certificate never expires.
`user_id` is `null` once the certificate is expired, which is when the current
time is more than 300 s (`EXPIRY_CLOCK_SKEW_SECS`) past `cert_not_after`; an
expired certificate links no owner. `cert_not_after` stays in the entry so an
app can see why. An app that treats "expired means unlinked" can drop the owner
link itself when its clock passes `cert_not_after`, without polling again.
The same entry shape appears in `GET /presence`, `GET /presence/online`,
`GET /presence/foaf`, `GET /presence/find/:id`, `GET /presence/status/:id` and
the `presence.agent_discovered` event.

```json
{"agent_id":"…","machine_id":"…","user_id":"…","cert_not_after":1830000000,
 "addresses":["203.0.113.5:5483"],"announced_at":1800000000,"last_seen":1800000010}
```

## Contacts, machines, and trust

### Contacts

| Method | Endpoint | CLI | Purpose |
|---|---|---|---|
| GET | `/contacts` | `x0x contacts list` | List contacts |
| POST | `/contacts` | `x0x contacts add ...` | Add a contact |
| POST | `/contacts/trust` | `x0x trust set ...` | Quick trust update |
| POST | `/contacts/prune` | `x0x contacts prune [--dry-run <BOOL>] [--older-than-secs <SECONDS>]` | Count or remove unused `Unknown` contacts (durable owner token required). See [Who is a contact](#who-is-a-contact) |
| PATCH | `/contacts/:agent_id` | `x0x contacts update ...` | Update trust, identity type, or local label (`""` clears) |
| DELETE | `/contacts/:agent_id` | `x0x contacts remove <agent_id>` | Remove a contact |
| POST | `/contacts/:agent_id/revoke` | `x0x contacts revoke ...` | Revoke a contact |
| GET | `/contacts/:agent_id/revocations` | `x0x contacts revocations <agent_id>` | List revocations |
| POST | `/contacts/:agent_id/dm-allow` | `x0x contacts allow-dm <agent_id>` | Accept direct messages from an agent without trusting it (durable owner token required). See [Allow direct messages only](#allow-direct-messages-only) |
| DELETE | `/contacts/:agent_id/dm-allow` | `x0x contacts revoke-dm <agent_id>` | Remove the local DM-allow record (durable owner token required) |

#### Allow direct messages only

`POST /contacts/:agent_id/dm-allow` makes this daemon deliver direct messages
from one agent and gives that agent nothing else. The daemon needs no
`user.key`, and the agent need not have written first. Two daemons without an
owner start a conversation when each one allows the other:

```bash
x0x contacts allow-dm <agent_id>
```

The record is local and unsigned, and never leaves the daemon. The contact's
trust level does not change. The record does not make the agent a trusted
publisher on topics, does not let riders write to it, and has no effect on
exec, connect or calls. A `Dm` share grant is different: its holder is a
trusted publisher and a permitted rider target. `POST /grants` still answers
409 without a `user.key`.

If the agent has a verified owner when you allow it, the record is bound to
that owner (`owner_user_id` in the response). It has no effect while the
agent's verified owner is another one or cannot be verified. Call the route
again to bind the record to the current owner. With `owner_user_id: null` the
record names the agent key alone.

A block, a revocation or a machine-pin mismatch always wins. Blocking,
revoking or removing the contact deletes the record, and unblocking does not
bring it back.

The response is `{"ok": true, "agent_id": "...", "owner_user_id": null,
"dm_allowed": true, "dm_standing": "dm_allow"}`. Queued requests from the agent
that the record admits are released, and `released_queued_dms` then gives their
number. Errors: 400 for a malformed id or the daemon's own agent, 403 for a
revoked agent or a token that is not the durable owner token, 409 for a blocked
contact, and 503 while the trust evidence is busy.

`DELETE` answers with `removed` and the agent's remaining `dm_standing`. If that
is `share_grant`, revoke the grant with `DELETE /grants/:id` to stop the
messages.

`GET /contacts` gives each contact `dm_allowed` (whether its direct messages
are delivered now) and `dm_standing`:

| `dm_standing` | Meaning |
|---|---|
| `same_owner`, `trusted`, `share_grant`, `dm_allow` | Delivered, for this reason |
| `dm_allow_inactive` | A DM-allow record exists, but its owner is not the agent's verified owner now |
| `none` | Held as a request, or refused |
| `blocked`, `revoked`, `machine_mismatch` | Refused |
| `evidence_busy` | Not known yet; ask again |

#### Derived display names on `GET /contacts`

`GET /contacts` derives a display name on read for each contact without modifying
its stored `label`, and returns four additive fields alongside the existing
fields (including raw `label` and `self_name`):

| Field | Type | Meaning |
|---|---|---|
| `display_name` | string | Always present. Sanitised chosen name, or the first 8 hex characters of `agent_id`. |
| `name_source` | string | Open enum naming the source that supplied `display_name` (see below). Clients should handle unknown values gracefully. |
| `name_conflict` | boolean | `true` when a claimed name clashes with another non-blocked contact or a local name. |
| `name_qualifier` | string (optional) | Local owner petname for the contact's verified owner, when known; omitted when absent. |

Precedence order for `name_source` (first non-empty sanitised source wins):

| `name_source` | Meaning |
|---|---|
| `user_label` | `Contact.label` recorded as set by the local user (`POST /contacts` or `PATCH /contacts/:agent_id`). |
| `legacy_label` | `Contact.label` stored without local or card provenance (for example before label provenance was recorded). Shown at user-label rank, reported separately as unconfirmed. |
| `advertised` | Last verified V3 announce `self_name` from the contact's authority machine, persisted across discovery TTL expiry and restart in `contact-names.json` (contacts only; dropped on revocation or explicit clear). |
| `own_machine` | Owner-signed `MachineNames` record (`display_name` for the daemon agent on that machine when set, else `machine_name`, formatted as `<machine_name> · <short_id>` when more than one own agent runs on the same machine) for a certified, enrolled, unrevoked own machine. |
| `card` | `Contact.label` recorded as written from an imported agent card or accepted contact request. |
| `group` | Raw `GroupMember.display_name` (never the hex fallback) from a non-withdrawn group where both the contact and the local agent are active members, tie broken by lowest group id. |
| `hex` | First 8 lowercase hex characters of `agent_id`. |

Every `display_name` (including user labels) has ANSI escapes, control
characters, Unicode format/bidi characters and blank-looking invisible filler
characters (such as Braille blank, Hangul fillers, Khmer inherent vowels and
the combining grapheme joiner) stripped, whitespace collapsed, and UTF-8 length
capped at 128 bytes on a character boundary; if nothing remains, derivation
falls through to the next source. Stored labels are never rewritten.

`name_conflict` compares claimed names (`advertised`, `card`, `group`,
`legacy_label`) against each other and against local names (the local profile
names, enrolled own-machine names, owner petnames and other non-blocked
contacts' `user_label`s) after NFKC normalisation, format and invisible-filler
stripping, and case-folding. Lookalike characters from different scripts (cross-script
homoglyphs) are not fully caught. A `user_label`, `own_machine` name, or local
name is never marked because of another contact's claim. Contacts sharing a
verified owner or running on one of the user's own machines do not conflict
with each other, and blocked contacts never cause conflict marks on others.
Derived names are display-only and are never accepted as identifiers for
routing, trust or DM admission.

#### Contact requests

A contact request asks an agent to connect. It carries the sender's signed card
and an optional note, and it stays apart from direct messages. When the
recipient accepts it, each side may send direct messages to the other.

| Method | Endpoint | CLI | Purpose |
|---|---|---|---|
| GET | `/contact-requests` | `x0x contacts requests list` | List received requests that wait for a decision, newest first |
| POST | `/contact-requests` | `x0x contacts requests send <agent_id> [--to-user-id <HEX>] [--note <TEXT>] [--card-link <LINK>]` | Send a request (durable owner token required) |
| GET | `/contact-requests/outbound` | `x0x contacts requests outbound` | List sent requests that an accept can still answer, newest first |
| POST | `/contact-requests/:agent_id/accept` | `x0x contacts requests accept <agent_id> <request_id>` | Accept a received request (durable owner token required) |
| DELETE | `/contact-requests/:agent_id` | `x0x contacts requests dismiss <agent_id>` | Dismiss a received request (durable owner token required) |

Rider tokens are refused on all of them. Both lists answer
`{"ok": true, "count": 1, "requests": [...]}`. Times are Unix seconds.

A received request has `agent_id`, `request_id`, `owner_verified`,
`owner_user_id`, `display_name`, `note`, `to_user_id`, `card_link`, `created_at`
and `expires_at`. The sender chose `display_name` and `note`, and nothing checks
them. Requests from agents without a verified owner are dropped unless the
daemon config has `accept_unverified_connect_requests = true` (default `false`).

**Send.** The body is `agent_id` and, optionally, `to_user_id` (the owner that
the agent must have, or it drops the request), `note` (at most 280 characters)
and `card_link` (this agent's own signed card as a compact v3 link; the daemon
makes one when it is omitted). The response is `{"ok": true, "status": "sent",
"agent_id": "...", "request_id": "..."}`. `sent` means that the request was
handed to the mesh. The recipient never answers a request that it drops or
dismisses, so it stays in the outbound list until `reply_until`.

**Accept.** The body needs the `request_id` that the user approved. The sender
becomes at most a `Known` contact with a DM-allow record, and gets this agent's
signed card. It never becomes `Trusted`. Queued direct messages that the record
admits are released, and `released_queued_dms` then gives their number.

**Dismiss.** The sender is not told. More requests from it, or from any agent of
its verified owner, are dropped for 30 days.

| Status | When |
|---|---|
| 400 | A malformed id, a missing or unknown body field, a note that is too long, a `card_link` that is not this agent's own signed v3 link, or a request to the daemon's own agent |
| 403 | The token is not the durable owner token, or the agent is revoked |
| 404 | Nothing is pending from this agent |
| 409 | `unsupported_by_peer` (the recipient has no current verified advert for contact requests; `reason` says which), another request is pending (`pending_request_id`), the agent is blocked, or this machine may not sign for the agent |
| 413 | The request with its card is over 24 KiB |
| 429 | Too many sent requests are unanswered |
| 503 | The contact-request service is not available |

A failed send gives the same status and `error` code as `POST /direct/send`.

#### Release queued DMs on trust

When a sender is set to `Trusted` through `POST /contacts/trust`,
`POST /contacts`, `PATCH /contacts/:agent_id`, or `POST /agent/card/import`,
and the caller holds the **durable owner token**, that sender's queued direct
messages are released through the same path as
`POST /direct/requests/:id/accept`: revocation check, durable history commit,
delivery to `/direct/events`, `/ws/direct` and webhooks, and a late durable v2
`Accepted` ACK to the verified original sender. A session token
still changes the trust level but does not release the queue. Nothing is
released when the stored trust stays `Blocked`, for example for a revoked key,
or for a card import whose trust change is ignored.

When at least one queued message is released, the success response
(`200`, or `201` for `POST /contacts`) carries an additive optional integer
field `released_queued_dms` with the number released. The field is omitted
when nothing is released.

### Who is a contact

An identity announcement does not make an agent a contact. An agent that this
daemon has only heard announce itself is in the discovery caches
(`GET /agents/discovered`), which are bounded and expire. An application that
listed such agents from `GET /contacts` must read `/agents/discovered`.

An agent becomes a contact when:

- you add it (`POST /contacts`, or an agent card import);
- you trust, block, revoke or pin it. Each call also records the machine from
  the agent's last announcement, when the daemon has one;
- this daemon sends it a direct message with `POST /direct/send`, or you accept
  a direct-message request from it. Such a contact is `Unknown`;
- you allow its direct messages with `POST /contacts/:agent_id/dm-allow`. Such a
  contact is `Unknown` too.

An unsolicited inbound direct message and membership of the same group do not
make a contact. An announcement refreshes the machine records of an agent that
is already a contact.

`POST /contacts/prune` removes the contacts that an older daemon kept for
agents it had only heard announce. Optional JSON body:

```json
{ "dry_run": true, "older_than_secs": 2592000 }
```

`dry_run` defaults to `true`: the call then removes nothing. `older_than_secs`
keeps a contact that was added more recently. The response is
`{"ok": true, "candidates": 3057, "removed": 0, "remaining": 3069, "dry_run": true}`:
`candidates` is the number of contacts that match, `removed` the number this
call removed, and `remaining` the number of contacts after the call.

A contact is a candidate only when all of these are true: its trust level is
`unknown`; it has no label; its identity type was never changed; it has no
pinned or labelled machine, no machine that is revoked and no imported card;
it is not revoked; it has no DM-allow record; and the daemon neither sent it a
direct message nor accepted one from it. A daemon that keeps no direct-message history
(`[history] enabled = false`, or `dm_recording = "ephemeral"`) knows only the
direct messages sent since this rule shipped.

The daemon runs the same removal once, at its first start with this rule, and
logs the count. A daemon that keeps no direct-message history does not run it;
use the route.

### Machines

| Method | Endpoint | CLI | Purpose |
|---|---|---|---|
| GET | `/contacts/:agent_id/machines` | `x0x machines list <agent_id>` | List machine records |
| POST | `/contacts/:agent_id/machines` | `x0x machines add <agent_id> <machine_id> [--label <LABEL>] [--pin]` | Add a machine record |
| DELETE | `/contacts/:agent_id/machines/:machine_id` | `x0x machines remove <agent_id> <machine_id>` | Remove a machine record |
| POST | `/contacts/:agent_id/machines/:machine_id/pin` | `x0x machines pin <agent_id> <machine_id>` | Pin a machine |
| DELETE | `/contacts/:agent_id/machines/:machine_id/pin` | `x0x machines unpin <agent_id> <machine_id>` | Unpin a machine |

### Trust evaluation

| Method | Endpoint | CLI | Purpose |
|---|---|---|---|
| POST | `/trust/evaluate` | `x0x trust evaluate <agent_id> <machine_id>` | Evaluate trust decision for a pair |

### Example: add machine

```bash
curl -X POST http://127.0.0.1:12700/contacts/<agent_id>/machines \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"machine_id":"<hex>","pinned":true}'
```

Trust levels: `blocked`, `unknown`, `known`, `trusted`

Identity types: `anonymous`, `known`, `trusted`, `pinned`

## Direct messaging

| Method | Endpoint | CLI | Purpose |
|---|---|---|---|
| POST | `/agents/connect` | `x0x direct connect <agent_id> [--wait <secs>]` | Establish a direct connection (optional `wait_secs` body field `1..=300` waits reactively for discovery/reachability before returning; a larger value is clamped to 300; `0` or no field makes one attempt). With a wait, a failed attempt is retried only when discovery changes the agent's route, and no attempt starts after the window ends: an agent that was never discovered is `NotFound` |
| POST | `/machines/connect` | `x0x machines connect <machine_id>` | Establish a machine-id transport connection |
| POST | `/direct/send` | `x0x direct send <agent_id> <message> [--require-ack-ms <ms>] [--prefer-raw-quic-if-connected <BOOL>] [--raw-quic-receive-ack-ms <ms>] [--stop-fallback-on-raw-error] [--require-gossip] [--no-durable-ack] [--logical-id <token>] [--deliver-until-ms <unix_ms>] [--ack-timeout-ms <ms>] [--queue-on-timeout <duration>] [--no-queue] [--to-rider <sub_agent_id>]` | Send a direct base64 payload (or an owner-to-rider DM envelope when `target_sub_agent_id` is set). Durable-by-default since v0.38.0. With `deliver_until_ms` the daemon stores the send immediately and answers 202 `outcome: "queued"`; see [Queued durable send](#queued-durable-send-1109). By default, a durable send that fails with a retryable error (timeout, offline/disconnected peer, undiscovered recipient, or transient sender network/publish fault) is queued for up to 24 h (`202 outcome: "queued"`); pass `queue_on_ack_timeout_ms: 0` (`--no-queue`) to opt out or a positive duration (`--queue-on-timeout`) to override; see [Queue on ACK timeout](#queue-on-ack-timeout-2378-24-h-default) |
| POST | `/direct/typing` | `x0x direct typing <agent_id> [--active <BOOL>]` | Send one ephemeral [typing indicator](#typing-indicators-2879) on a direct connection that is already open. Off by default |
| GET | `/direct/connections` | `x0x direct connections` | List active direct connections |
| DELETE | `/direct/receipts/:logical_id?agent_id=<hex>` | `x0x direct cancel <logical_id> <agent_id>` | Cancel a [queued send](#queued-durable-send-1109) that is still held. 200 with `status: "cancelled"`; 404 `not_queued` when none is held; 503 `outbox_not_durable` when the cancel cannot be recorded (the send stays held); 409 `send_in_flight` while an attempt is in flight (it cannot be recalled; retry after it ends) |
| GET | `/direct/receipts/:logical_id?agent_id=<hex>[&wait=<secs>]` | `x0x direct receipt <logical_id> <agent_id> [--wait <secs>]` | Outcome of a durable send made under `logical_id` to `agent_id`: `delivered`, `delivered_late`, `pending` or `unknown`, and for a queued send also `queued`, `expired`, `failed` or `cancelled` (#1109). Optional `wait` blocks reactively up to `86400` s (24 h) until a final state is reached; returns HTTP 200 with `"timed_out": true` on timeout (CLI exits non-zero). See [Durable send receipts](#durable-send-receipts-1109) |
| GET | `/history/message/:msg_id` | `x0x history message` | Point lookup of one durable history row by exposed `msg_id` (64 hex; canonical group ids need `?scope=`); 404 when absent, 400 on malformed id. Same record shape as `/history` (issue #319) |
| GET | `/direct/events` | `x0x direct events [--backfill <N>] [--include-protocol]` | SSE stream of direct messages, pending DM requests (`direct.request`), local DM request outcomes (`direct.request.accepted`, `direct.request.dropped`), and durable send receipt transitions (`direct_send.delivered`, `direct_send.failed`, `direct_send.cancelled`, `direct_send.expired`; owner-only, riders rejected `403`). Omits daemon-internal protocol frames by default (`?include_protocol=true` opts in with the durable owner token and is ignored for browser session tokens) and includes `content_type`. `direct.request` data objects carry `"type": "direct.request"` alongside `DmRequestSummary` fields so JSON consumers (`x0x direct events --json`) can distinguish them from `direct_message`. `?backfill=N` replays up to `N` stored `dm:` rows as `history_direct_message` events and up to `N` pending `direct.request` events before `event: live` (`{}`) and live frames (ADR-0023 §7); a lagged `dm_requests` receiver emits `event: resync` with `"stream":"direct.request"`, and a lagged broadcast receiver emits one for `"direct.request"` (a lost `direct.request.accepted` / `direct.request.dropped`) and one for `"direct_send"`. `"stream":"direct_message"` means that this client read too slowly and the daemon dropped its oldest queued DMs. With `?include_protocol=true` and the durable owner token the stream also carries `a2a.push`, `a2a.stream` and `a2a.stream_end`: retained pushes come before `event: live`, and a broadcast lag sends `"stream":"a2a"` and then the missed pushes. Reconcile missed DMs through [`/history`](#durable-history-adr-0023), pending requests through `GET /direct/requests`, and send receipts through `GET /direct/receipts/:logical_id` |
| GET | `/direct/requests` | `x0x direct requests list [--sender-agent-id <HEX>] [--sender-user-id <HEX>] [--limit <N>]` | List pending inbound DM requests from cert-verified non-trusted senders (owner-only; riders rejected 403). Optional filters `sender_agent_id` (64 hex), `sender_user_id` (64 hex), and `limit` (1–512, default 100). `preview` is `null` for a non-text payload and for an A2A-over-x0x (`a2a/1`) envelope. |
| POST | `/direct/requests/:id/accept` | `x0x direct requests accept <id> [--trust-sender <BOOL>] [--allow-dm] [--accept-all-from-sender]` | Approve a pending DM request (32-hex `id`; durable owner token required). Optional JSON body `{"trust_sender": false, "allow_dm": false, "accept_all_from_sender": false}` (`trust_sender` defaults to `false`; bare accept delivers that request once without changing contact trust; pass `"trust_sender": true` / `--trust-sender true` to promote to `Trusted` for ongoing DMs, or issue a `dm` share grant). `"allow_dm": true` / `--allow-dm` accepts the sender's future DMs without trusting it: it stores a [DM-allow record](#allow-direct-messages-only) bound to the owner that the request was held under, and works without a `user.key`. `allow_dm` and `trust_sender` both `true` is a 400. The response and the event carry `dm_allowed`. A 0.68 daemon refuses the `allow_dm` field with 400. Other queued requests of the sender stay queued unless `accept_all_from_sender` is `true`. Commits accepted rows to `history.db`, promotes the sender to `Trusted` when `trust_sender` is `true`, fans out to live DM subscribers, and emits local `direct.request.accepted` on `/events`, `/direct/events`, `/ws`, and `/ws/direct`. Returns 403 for revoked senders/machines, 409 for blocked senders regardless of `trust_sender` (Blocked is sticky; unblock via `PATCH /contacts/:agent_id` or `x0x contacts update` / `x0x trust set` first, or drop the request), 404 when absent or expired. Under `accept_all_from_sender: true`, a partial batch where some rows commit and a later row is revoked, blocked, or fails storage returns 403, 409, or 500 with `accepted_count > 0`, `accepted_ids`, and `failed` (each entry includes `"restored": true\|false`); clients should inspect `accepted_ids` and `failed` rather than only the HTTP status code. Restored revoked or blocked rows remain listed in `GET /direct/requests` until deleted with `DELETE /direct/requests/:id` or expired (7-day TTL). |
| DELETE | `/direct/requests/:id` | `x0x direct requests drop <id> [--block-sender]` | Drop a pending DM request without writing to history or delivering to subscribers (32-hex `id`; durable owner token required). Optional JSON body `{"block_sender": false}`; when `true`, sets the sender to `Blocked` and purges remaining queued requests from that sender. Emits local `direct.request.dropped` on `/events`, `/direct/events`, `/ws`, and `/ws/direct`. |

The daemon does not interpret chat payloads. Chat apps should use the shared
[`x0x.msg.v1` chat envelope](chat-envelope.md).

### Direct send request body

```json
{
  "agent_id": "8a3f...",
  "payload": "aGVsbG8=",
  "logical_id": "order-42"
}
```

`agent_id` and `payload` are the only required fields. Everything below is
optional.

Optional field `prefer_raw_quic_if_connected` (bool): when a live transport
connection to the recipient exists, deliver over raw QUIC instead of the
gossip inbox. **Defaults to `true` since v0.37.0** (previously `false`);
omitting the field selects the daemon default, so clients that relied on the
old default must now send `"prefer_raw_quic_if_connected": false` explicitly.

Optional field `require_durable_app_ack` (bool): choose the receipt semantics.
**Defaults to `true` since v0.38.0** (ADR 0030 §4) — this endpoint is a
*product-tier* surface, so a `200` means the recipient daemon durably
committed the message to its history store and completed local dispatch, not
merely that it accepted the envelope.

Pass `false` to opt out and get v1 semantics, where `200` means "accepted for
delivery". Opting out is the right choice when reaching a peer that has not
upgraded matters more than the stronger receipt: a durable send to a peer
running 0.37.x — or to any peer without durable history enabled — answers
**409 `recipient_ack_semantics_unavailable`** instead of delivering.

A recipient that sets `[history] dm_recording = "ephemeral"` (ADR 0116)
still advertises durable ACKs but does not commit ordinary DMs. It
withholds the durable ACK and sends no refusal, so a durable send to it
ends in the ordinary ACK timeout, not a 409. Use
`require_durable_app_ack: false` to reach such a recipient.

Two consequences worth planning for:

- A durable send never uses the raw-QUIC fast path, because raw QUIC yields a
  transport receipt that cannot certify a durable commit. `prefer_raw_quic_if_connected`
  is therefore ignored unless you also pass `require_durable_app_ack: false`.
- A committed durable DM is never re-emitted live after a recipient restart
  (owner decision 2026-12-17, #2733): a sender retry that matches an
  already-committed row re-ACKs `Accepted` without pushing a second live frame.
  Consumers recover missed deliveries via [`GET /history`](#durable-history-adr-0023),
  `GET /direct/events?backfill=N`, `GET /ws/direct?backfill=N`, or the rider
  inbox; DM frames carry optional `request_id` (32 hex) and `msg_id` (64 hex)
  for deduplication.

Optional field `logical_id` (string): a caller-supplied idempotency key for
this logical send, **valid only on a durable send**. 1–128 characters of
`a`–`z`, `0`–`9`, `-`, `_`, `.`, or `:`; uppercase, whitespace, and non-ASCII
are rejected rather than normalized, so two tokens that differ only in case
stay two distinct requests.

The durable requirement is not a formality: everything below is a promise the
*recipient's* durable path makes — its replay binding and its durable-history
lookup are what recognise a retry. A v1 send would carry a derived id on the
wire that no receiver consults, so the guarantee would not exist. Sending
`logical_id` with `require_durable_app_ack: false` is therefore a **400
`logical_id_requires_durable_ack`**, not a silent no-op: a caller who asked for
retry identity and quietly got fire-and-forget would not find out until
duplicates appeared. (`x0x direct send` rejects `--logical-id` with
`--no-durable-ack` at the CLI, before the round trip.)

Resending the same `logical_id` to the same recipient — after a timeout, a
reconnect, or a full process restart — is *the same request*, not a second
message: the recipient recognises it and re-ACKs the original commit instead of
storing a duplicate. When a durable send omits the field, the daemon makes
one: `auto:<uuid-v4>` (lowercase, hyphenated), new for each call (#2378). The
response gives it back as `logical_id` on 200 and on the 504 `ack_unknown`
body, so the caller can read the outcome with
[`GET /direct/receipts/:logical_id`](#durable-send-receipts-1109). To resend
without a risk of a duplicate, resend with that `logical_id`; a resend without
it gets a new id and is a new message. A send with
`require_durable_app_ack: false` gets no id and a fresh random request id, as
before.

The daemon derives the 128-bit wire request id as
`blake3::derive_key("x0x dm logical request id v1", sender_agent_id ‖
recipient_agent_id ‖ logical_id)` truncated to its leading 16 bytes. Both agent
ids are mixed in, so the same token addressed to two different recipients
yields two different requests. The token itself never goes on the wire.

Reusing a `logical_id` for *different* payload bytes is a **409
`idempotency_conflict`** — see below.

Optional field `target_sub_agent_id` (64-hex string): address an owner direct message to a specific rider sub-agent hosted on a same-owner recipient daemon (or on this daemon via loopback). Owner tokens only (`403` for rider tokens), and same owner only: if the recipient daemon's owner is verified (via `OwnerTrust` / identity discovery certificate) and differs from this daemon's owner, `POST /direct/send` refuses before sending or queueing with **`403 owner_rider_requires_same_owner`** and a `hint` pointing to `x0x harness dm --as <label> <daemon_agent_id> <sub_agent_id> <message>` (`POST /rider/dm/send`); when the recipient owner is not yet known/verified, the send proceeds so same-owner cross-machine sends still work while owner sync is pending. When set, the daemon wraps the payload in the `application/x0x-owner-rider-dm+json` v1 envelope (prefix `x0x-owner-rider-dm-v1\0` + JSON `{v: 1, target_sub_agent_id, body_b64, owner_provenance: {cert_b64, owner_user_id, daemon_agent_id}, sent_at_ms?}`) before outbox queuing or send so durable ACKs, `logical_id`, `deliver_until_ms`, and original authoring time (`sent_at_ms`, clamped on receipt to `seen_at_ms`) apply unchanged. Plain sends without `target_sub_agent_id` whose payload starts with `x0x-owner-rider-dm-v1\0` or declares `"content_type": "application/x0x-owner-rider-dm+json"` are rejected with `403`. Remote sends require positive capability evidence of `owner_rider_dm_v1` (bit 28 on `CapabilityRegistry`): a recipient whose advert is known to lack the bit answers `409 recipient_upgrade_required`; with no current verified advert the send is queued on the durable outbox (`202`, outcome `queued`, `queued_after` `recipient_capability_pending`) and retried until `deliver_until_ms` or an advert arrives, or answers `409 recipient_capability_pending` when queueing is unavailable, never with silent storage or fallback; loopback sends bypass the capability gate and wake `/rider/events`. On the receiving daemon, `GET /rider/inbox` and `GET /rider/events` expose verified same-owner messages (with `dm:read` scope, non-expired certificate, and unrevoked sender/rider) with `content_type: "application/x0x-owner-rider-dm+json"`, inner `body_b64`, `rider_provenance: null`, `owner_provenance: {owner_user_id, daemon_agent_id, verified_at_ingest: true}`, `addressed_to_me: true`, `is_self: false`, and `same_owner: true`; envelopes whose verified owner differs from the receiving daemon's owner are never moved to the plain DM inbox and are hidden with `owner_rider_owner_mismatch` (logged rate-limited at `info` level with the `x0x harness dm` remedy). Verified same-owner owner-to-rider DMs wake the target enrolled harness after a short delay when unread and both authored (`sent_at_ms`) and received (`seen_at_ms`) times are within 15 minutes; older DMs stay inbox-only, and plain DMs without `target_sub_agent_id` never wake a harness.

> **Removed (ADR 0030 §4): `require_gossip_ack`.** Setting this field in any
> form — `true`, `false`, or a non-boolean — is now **400
> `require_gossip_ack_removed`**. An explicit `null`, like omitting it, is
> accepted. Accepting the field as a silent no-op was rejected in review: a
> client that passed `require_gossip_ack: false` for fire-and-forget would
> otherwise get a blocking durable send and no signal that its request had been
> reinterpreted. Choose receipt semantics with `require_durable_app_ack`
> instead.

### Per-request ACK timeout (#2378)

`ack_timeout_ms` (CLI `--ack-timeout-ms`) sets the per-attempt ACK timeout
for this one send. The daemon clamps it to 2000–20000 ms; a value out of range
is clamped, not refused. Without it each attempt waits 8000 ms. The send makes
two attempts with one backoff equal to the attempt timeout, so the ACK window
is three times the value: 24 s by default, 60 s at 20000 ms. A durable 504
reports that window as `ack_window_ms`. Other daemon senders (WebSocket,
stores, group control) keep their own timeouts.

A non-durable send (`require_durable_app_ack: false`) also waits per attempt
for its ACK, so it accepts the field. A queued send (`deliver_until_ms`) uses
the worker's own attempt budget (15 s, shortened by the deadline), so the two
fields together are 400 `ack_timeout_with_deliver_until`; the CLI refuses
`--ack-timeout-ms` with `--deliver-until-ms`. When `--ack-timeout-ms` is passed,
`x0x direct send` raises its client HTTP timeout from 90 s to 125 s
(`DIRECT_SEND_ACK_TIMEOUT_CLI_TIMEOUT`) so it outlasts the worst-case 118.75 s
daemon send budget (`ack_timeout_ms = 20000`) and still receives the 504 body.

Do not confuse it with `require_ack_ms`: that field is a post-send liveness
probe of the recipient's receive pipeline and does not change how long the
send waits for the message ACK. The probe result is the `require_ack` object in
the `200` body:

| `require_ack` | Meaning |
|---|---|
| `{"ok":true,"rtt_ms":<ms>,"source":"probe"}` | The probe measured this round trip |
| `{"ok":true,"rtt_ms":null,"source":"recent_activity"}` | Recent traffic already proved the peer live, so nothing was measured (#2659). `rtt_ms` is `null`, not `0` |
| `{"ok":true,"rtt_ms":<ms>,"source":"durable_ack","path":...}` | No direct connection to probe; the time is from send to durable ACK (#2658) |
| `{"ok":false,"error":"no_direct_connection","path":...}` | No direct connection, and the send was not durable |
| `{"ok":false,"error":"probe failed: ..."}` | The probe failed |

### Queue on ACK timeout (#2378, 24 h default)

Durable user sends (`require_durable_app_ack` true/omitted, without
`deliver_until_ms`) default `queue_on_ack_timeout_ms` to **24 hours**
(`86_400_000` ms). An online peer still takes the fast synchronous path and
returns `200 OK` (recipient durably committed). When a durable send fails with
any retryable error that the [queued send](#queued-durable-send-1109) outbox
retries — including post-publish or pre-publish `timeout`
(`ack_wait_ms == 0` or `stages` absent), `peer_likely_offline`,
`peer_disconnected`, `recipient_undiscovered`, `no_connectivity`,
`publish_failed`, `recipient_ack_semantics_unavailable`,
`recipient_key_unavailable`, `recipient_key_invalid`,
`local_gossip_unavailable`, `receiver_backpressured`, and
`recipient_capability_pending` — the daemon stores the send on the outbox
under the same `logical_id` (the caller's or the `auto:` id) and so the
same `request_id`, with `deliver_until_ms` = now + the horizon (24 h by default,
or an explicit positive `queue_on_ack_timeout_ms` clamped to 24 h), records the
DM contact interaction and `pending` history delivery state like
`deliver_until_ms`, and answers 202:

```json
{"ok": true, "outcome": "queued", "queued_after": "ack_timeout",
 "logical_id": "auto:0b6c...", "agent_id": "8a3f...", "request_id": "5c1e...",
 "deliver_until_ms": 1795000900000, "reason": "ack_timeout",
 "strict_gate_ms": 12, "publish_ms": 3000, "ack_wait_ms": 24000,
 "elapsed_ms": 27012, "budget_stage": "ack_wait_ms"}
```

For `timeout` errors `queued_after` is `"ack_timeout"` (with `reason` and
any present stage timers copied from the 504); for other retryable errors
`queued_after` is the route error code (such as `"peer_likely_offline"`,
`"peer_disconnected"`, or `"recipient_undiscovered"`).

`queued` is not delivered: callers checking only `ok: true` must inspect
`outcome` (`"queued"` means held in the sender outbox, not committed by the
recipient yet; the worker retries for up to 24 h and the recipient deduplicates
the same `request_id`). A queued `202` response does **not** carry a
`require_ack` block (even when `require_ack_ms` was passed), and a `202` with
`queued_after: "recipient_key_unavailable"` does **not** record a DM contact
entry (so a mistyped `agent_id` is not added as a contact). Read the outcome
with `GET /direct/receipts/:logical_id`; it reads `queued`, then `delivered`
(or `expired`, `failed`, `cancelled`), as for any queued send.

Opt-outs and exclusions:
- Pass `"queue_on_ack_timeout_ms": 0` (CLI `--no-queue`) to disable queueing and
  receive the synchronous error (e.g. 504 `ack_unknown`, 502 `peer_likely_offline`)
  immediately.
- Non-durable sends (`require_durable_app_ack: false`) never queue and stay
  unaffected by the implicit default (only an *explicit* non-zero
  `queue_on_ack_timeout_ms` with `require_durable_app_ack: false` answers 400
  `queue_on_ack_timeout_requires_durable_ack`).
- Daemon-internal protocol payloads (`x0x-exec-v1\0` and `protocol/*` frames
  classified by `classify_dm_content`) stay unqueued unless explicitly opted in.
  Owner-to-rider DMs (`target_sub_agent_id` set) are user-facing and inherit the
  24 h default queue.
- Non-retryable errors (such as 403 `recipient_rejected`,
  `recipient_pairing_denied`, `recipient_machine_revoked`, 409
  `idempotency_conflict`, `recipient_upgrade_required`,
  `recipient_capability_unavailable`, 413 `payload_too_large`, and 500
  `envelope_construction`) are never queued, and when the outbox refuses the
  send (full, `idempotency_conflict`, `send_in_flight`, write failure) the
  original error response still answers.

An explicit non-zero `queue_on_ack_timeout_ms` with `deliver_until_ms` answers
400 `queue_on_ack_timeout_with_deliver_until`, because that send is queued from
the start. The CLI refuses `--queue-on-timeout` with `--no-durable-ack` and
with `--deliver-until-ms`, and refuses `--no-queue` with `--queue-on-timeout`
and `--deliver-until-ms`.

Two edge cases follow the retryable-error rule directly: an ADR-0043 pairing
denial on the raw-QUIC path can still surface as `publish_failed`, so under
default queueing (or an explicit positive `queue_on_ack_timeout_ms`) it is
queued and retried on the bounded outbox schedule until `deliver_until_ms`
(clamped to 24 h) rather than failing immediately; and owner-to-rider DMs
(`target_sub_agent_id`) are user-facing and inherit the 24 h default queue.
By contrast, exec frames (`EXEC_DM_PREFIX`, durable owner token) stay unqueued
by default and are queued only when explicitly opted in with a positive
`queue_on_ack_timeout_ms`.

`--queue-on-timeout` takes plain seconds (`900`) or `90s`, `15m`, `2h`. A
202 still exits 0, so a script must read `outcome`: `queued` is not
delivered. Text output prints `pending: queued (after <queued_after>)` and the
`x0x direct receipt <logical_id> <agent_id>` command (plus `QUEUED, not delivered`
on stderr with `--verbose`).

### Direct send ACK transport diagnostics

On a successful `POST /direct/send`, `path` names the payload send strategy.
It does not identify the transport that carried the winning application ACK.
When a verified durable (v2) ACK has a known ingress, the response also includes
`observed_ack_ingress`: `direct_typed` for the direct typed/raw-QUIC ACK path,
or `subscription` for the gossip inbox subscription. This field describes the
ACK's return transport, not the payload's route or whether a human read it.
It is omitted for v1/non-durable ACKs, publish-only responses, and unknown
ingress; absence is not evidence that a particular transport was used.

A durable send (`require_durable_app_ack`, the default) to another agent is
published to that agent's gossip inbox by design, even when a live direct
connection to the recipient exists, so a successful durable send reports
`path: "gossip_inbox"`. That value says nothing about whether a direct
connection exists. A send to the local agent reports `path: "loopback"`.
`prefer_raw_quic_if_connected` does not change this; it selects the raw-QUIC
fast path only for non-durable sends (`require_durable_app_ack: false`). When
a live direct connection exists, the recipient can still return the durable
ACK over it, which is reported as `observed_ack_ingress: "direct_typed"`;
`"subscription"` means the ACK came back through the gossip inbox
subscription (#2653).

### Direct send error codes

`/direct/send` failures answer with
`{"ok": false, "error": "<code>", "detail": "<human-readable>"}`.
Notable codes:

| Status | `error` | Meaning |
|---|---|---|
| 400 | `require_gossip_ack_removed` | The request set the removed `require_gossip_ack` field. Drop it; use `require_durable_app_ack`. |
| 400 | `deliver_until_requires_durable` | `deliver_until_ms` with `require_durable_app_ack: false`. A queued send is durable only (#1109). |
| 400 | `deliver_until_requires_logical_id` | `deliver_until_ms` without `logical_id`. The logical id is the key of the queued send and of its receipt. |
| 400 | `deliver_until_passed` | `deliver_until_ms` is not after the daemon's current time. |
| 400 | `deliver_until_too_far` | `deliver_until_ms` is more than 24 h after the daemon's current time. |
| 400 | `ack_timeout_with_deliver_until` | `ack_timeout_ms` with `deliver_until_ms`. A queued send uses the worker's attempt budget (#2378). |
| 400 | `queue_on_ack_timeout_requires_durable_ack` | Explicit non-zero `queue_on_ack_timeout_ms` with `require_durable_app_ack: false` (#2378). |
| 400 | `queue_on_ack_timeout_with_deliver_until` | Explicit non-zero `queue_on_ack_timeout_ms` with `deliver_until_ms`, which already queues the send (#2378). |
| 409 | `idempotency_conflict` (queued) | A queued send with this `logical_id` to this recipient is held, or was delivered, with different bytes. |
| 409 | `send_in_flight` | An attempt for this queued `logical_id` and recipient is in flight. Retry after it ends; then read the receipt. |
| 503 | `outbox_not_durable` | The queued send was written but the directory fsync failed: it is held and may still be sent, but may not survive a crash. Read its receipt or cancel it. |
| 429 | `outbox_full` | The queued-send outbox is full for this recipient (64 sends or 4 MiB) or for the daemon (1,024 sends or 32 MiB). Nothing was stored; an accepted send is never evicted. |
| 400 | `invalid_logical_id` | `logical_id` was empty, longer than 128 characters, or contained a character outside `[a-z0-9._:-]`. |
| 400 | `logical_id_requires_durable_ack` | `logical_id` was sent with `require_durable_app_ack: false`. Only the durable path honours the id; drop one or the other. |
| 403 | `recipient_pairing_denied` | The local ADR-0043 B/P gate denied the `(agent, machine)` pairing that the send resolved: a tombstone retired the binding (B), or a current placement record pins the agent to another machine (P). Nothing was sent. A retry fails the same way until the binding or placement changes. Rust callers get `DmError::RecipientPairingDenied { denial }`. Before this code, this denial answered 500 `envelope_construction` (gossip path) or 500 `publish_failed` (pinned path). A denial on the raw-QUIC path still answers `publish_failed`. |
| 403 | `recipient_machine_revoked` | The machine the send resolved for the recipient is revoked (ADR 0110 §3, D70). That device is denied and nothing was sent; the recipient agent keeps its group seats until the agent itself is revoked. A retry fails the same way until the recipient announces from another machine. Rust callers get `DmError::RecipientMachineRevoked { machine }`. A revoked binding answers `recipient_pairing_denied`. |
| 403 | `recipient_rejected` | The recipient's inbound trust policy rejected the DM. The JSON body includes an additive `reason` string from the recipient's `RejectedByPolicy` ACK and an optional `hint` string for the two DM-gate reasons (omitted for `reject_blocked`, `reject_machine_mismatch`, etc.): `queued_pending_approval` when the sender carries a verified owner certificate and the DM was held in the recipient's local requests queue (`dm_requests.db`) pending owner approval via `/direct/requests/:id/accept`; `reject_unverified_sender` when the sender is not trusted/same-owner/granted and has no verified owner certificate (or exceeded the 64 KiB request-queue payload cap); or the recipient's contact-policy denial string (`reject_blocked`, `reject_machine_mismatch`). The gate runs on the recipient, so a trust level that the sender sets in its own contacts does not change the result. For `reject_unverified_sender`, the message was **not** held: on the sender side, announce an owner certificate first (`x0x announce --include-user --consent`, which requires a user key and causes subsequent sends to queue for approval), or on the recipient side mark the sender `trusted` (`x0x trust set <sender> trusted`) or issue a `dm` share grant (`known`, the default of `x0x contacts add` and `x0x agent import`, is not enough). For `queued_pending_approval`, the recipient holds the message pending approval; do not resend (a second send queues a second copy); local history records `delivery_state: "pending_approval"` (for both synchronous sends and outbox sends) rather than `"failed"`. On durable sends (including an outbox send via `deliver_until_ms` or `queue_on_ack_timeout_ms`), the synchronous 403 body echoes `agent_id`, `logical_id`, and `request_id`, and the sender daemon retains a durable `pending` record (`reason: "queued_pending_approval"`, `hint`, never terminal `failed`) for up to 7 days across restarts while removing any queued send from the active retry schedule. When the recipient approves the request (or releases it via an active `dm` share grant or `Trusted` promotion), the recipient sends a late durable v2 `Accepted` ACK that settles the sender's receipt to `delivered_late`, updates outbound history to `delivered`, and pushes a `direct_send.delivered` (`late: true`) event on `/events`, `/direct/events`, `/ws`, and `/ws/direct`. Subscribe to those event streams instead of polling receipts. If no late ACK arrives in 7 days (the request expired, was dropped, or the recipient runs v0.65.0 or older), the receipt and outbound history read `expired`. The receipt keeps that outcome for another 24 hours, then reads `unknown`. An outbox send that receives `recipient_rejected` with a drop reason (such as `reject_unverified_sender`, `reject_blocked`, or `reject_machine_mismatch`) records receipt `status: "failed"` and `error: "recipient_rejected"` together with the recipient's `reason` (and `hint` when defined for that reason). |
| 403 | `owner_rider_requires_same_owner` | `POST /direct/send` with `target_sub_agent_id` (`--to-rider`) refused before sending or queueing because the recipient daemon belongs to a different verified owner. Response includes `detail` and a `hint` pointing to `x0x harness dm --as <label> <daemon_agent_id> <sub_agent_id> <message>` (`POST /rider/dm/send`). |
| 404 | `recipient_key_unavailable` | The recipient has published no KEM key, or is entirely unknown to this daemon — **no capability advert and no contact card at all**. A durable send to a stranger answers this, not the 409 below. This is not a trust decision; wait for the recipient's capability advert and send again (do not run `x0x trust set`). The `x0x` CLI prints this as a `next:` hint. |
| 409 | `recipient_key_invalid` | Our view of the recipient's key material has not converged. Transient — retry. |
| 409 | `recipient_ack_semantics_unavailable` | The send required ADR 0030 durable application-ACK semantics and the recipient advertises no current v2 capability. A peer you hold **any** contact card for lands here rather than on the 404 — including one whose advert has not converged yet, since that peer is known and may simply need upgrading. Returned after one forced targeted capability refresh, so it is fast and deterministic rather than a timeout. The daemon keeps non-blocked contacts' signed adverts across a restart (`<data_dir>/capability-adverts.bin`, at most 256) and verifies each entry again at startup; a restart alone does not cause this code while the stored advert's signed 900 s lifetime has not expired. The caller retries, surfaces "peer needs upgrade", or resends with `require_durable_app_ack: false` — the daemon never downgrades silently. A v0.68 or later recipient also causes this code when the payload is for a typed route that cannot give a durable ACK (reason `typed_route_not_durable`, #2618); earlier recipients sent no answer, and the send ended in 504. |
| 409 | `recipient_capability_pending` | The payload carries a durable obligation (a share grant, a predecessor relay or a requester offer) or an owner-to-rider DM (`target_sub_agent_id` / `owner_rider_dm_v1`) and the recipient has no current verified capability advert (#1158). Nothing was sent. The daemon asked the recipient for a targeted advert refresh. Retry (queued sends retry automatically until `deliver_until_ms` or the advert arrives); the send goes when the advert arrives. Ordinary DMs never get this code. Rust callers get `DmError::RecipientCapabilityPending { capability }`. |
| 409 | `recipient_capability_unavailable` | As `recipient_capability_pending`, but no verified advert arrived within one advert period (600 s). Nothing was sent. A later advert from the recipient lets a retry go. Rust callers get `DmError::RecipientCapabilityUnavailable { capability }`. |
| 409 | `recipient_refused_payload` | The recipient accepts you, but its handler for this typed payload refused it for good. Ordinary text messages never get this. |
| 409 | `idempotency_conflict` | The recipient already holds this `logical_id` bound to different bytes. **Retrying cannot succeed.** Either resend the original bytes under this id, or pick a new `logical_id`. |
| 413 | `payload_too_large` | The payload exceeds the cap for this recipient. Nothing was sent or queued. The body adds `max_payload_bytes` (the effective cap) and `limit_source`; see [Payload size limits](#direct-message-payload-size-limits). Send larger content with [`POST /files/send`](#file-transfers) or `x0x send-file`. |
| 504 | `timeout` | The send timed out before receiving the required ACK or before completing within the overall send budget. The DM may or may not have arrived. `DmError::Timeout` carries a typed `reason` (`TimeoutReason`) and this send's own `stages` (`Option<DurableSendStages>`), and the 504 JSON body keeps `error: "timeout"` while adding `reason` with one of four values: `deadline` when the outer overall send budget fired first (covering the raw-QUIC path, known-recipient redial, relay fallback, or stacked waits), or, for an inner attempt timeout, chosen in this precedence order: `advert_expired` (the recipient's capability advert was expired and not replaced by a fresh advert during refresh, or only retained peer evidence was available), then `ack_timeout` (the envelope was published and the ACK wait ran, `ack_wait_ms > 0`, with or without a live direct path; or nothing was published but a live direct path existed), then `no_live_path` (nothing was published to the gossip inbox and no live direct QUIC connection existed to the recipient agent or resolved machine). Before #2378 a gossip-only send that published and waited the full window reported `no_live_path`. When `DmError::Timeout` carries stage timings (every inner timeout and every strict outer-deadline timeout), the body also includes `strict_gate_ms`, `publish_ms`, `ack_wait_ms`, `elapsed_ms`, and `budget_stage` from this send itself rather than a shared slot. Durable 200 and 504 also include recipient ACK-publish diagnostics `last_ack_publish_ms` and `ack_publish_route_failed` (same fields on `GET /diagnostics/dm`). These are diagnostics, not a latency SLA. A durable 504 also has `outcome: "ack_unknown"` and `logical_id` (the caller's token, or the daemon's `auto:` id); query [`GET /direct/receipts/:logical_id`](#durable-send-receipts-1109) to learn whether the ACK arrived late (#1109). It also has `agent_id` (the recipient, 64 hex) and, when the gossip-inbox ACK wait ran (`ack_wait_ms > 0`) and `reason` is not `deadline`, `ack_window_ms` (the configured ACK window: every attempt's timeout plus the backoff between attempts, `24000` by default), `attempts` (`2` by default) and `path: "gossip_inbox"` (#2378). |

<a id="direct-message-payload-size-limits"></a>**Payload size limits.** All sizes are decoded payload bytes.

| Path | Cap |
|---|---|
| Gossip DM (every durable `POST /direct/send`) | 262,144 (256 KiB) when the recipient advertises `max_envelope_bytes` 278,528; otherwise the advertised value less 16,384, and never below 49,152 |
| Gossip DM to a recipient with no current verified advert, or to v0.68.0 or older | 49,152 (48 KiB) |
| Direct QUIC DM (`require_durable_app_ack: false` and a live connection, or the Rust API) | 4,194,247 (the 4 MiB ant-quic stream limit less 57 bytes of framing) |
| Typed protocol frames over gossip, except the predecessor relay | 49,152 (48 KiB) |
| First DM from a sender that is not accepted, held in the requests queue | 49,152 over gossip, 65,536 over direct QUIC |

A payload over the cap gets 413 at once. The daemon does not turn it into a
file transfer. `limit_source` says which cap applied:

- `local_gossip_cap` or `local_direct_cap`: this daemon's own cap.
- `peer_max_envelope_bytes`: the recipient's advert. The body also has
  `peer_max_envelope_bytes`.
- `peer_advert_missing`: no current verified advert. Retry after the
  recipient's next advert, or send a file.
- `typed_carrier_cap`: the fixed cap of a typed protocol frame.

The REST request body limit stays at 1 MiB. A 256 KiB payload is about 350 KB
in base64, so it fits. One REST request can carry about 768 KiB of payload, so
the REST body limit applies before the 4 MiB direct QUIC cap. A body over 1 MiB
gets a plain 413 from the HTTP layer, without these fields.

The two 409s prescribe opposite repairs and must not be conflated in client
code: `recipient_ack_semantics_unavailable` means *retry later or tell the user
to upgrade the peer*; `idempotency_conflict` means *these bytes will never be
accepted under this id*. Before v0.38.0 the conflict case was reported as
`recipient_ack_semantics_unavailable`, which sent clients down the wrong branch.

**CLI send timeout (#2376, #2378).** `x0x direct send` waits up to 90 s by
default (125 s when `--ack-timeout-ms` is specified) for `POST /direct/send`,
which is longer than the daemon's send budget, so it prints the daemon's 504
instead of a client timeout. Other CLI requests keep the 30 s limit. Whenever
the daemon's 504 response includes `outcome: "ack_unknown"` and a `logical_id`
(populated for durable sends in #2401), the CLI also prints a hint to re-run
with `--logical-id <logical_id>` to prevent a duplicate.

**Rollout note.** Because the default flipped to durable, clients that
previously got `200` from a 0.37.x peer will now get
`409 recipient_ack_semantics_unavailable` until that peer upgrades. This is
deliberate (ADR 0030 §2: never a silent downgrade). Handle the 409 as a
first-class UX state; where delivery matters more than the receipt, send
`require_durable_app_ack: false`.

### Recipient capabilities: `DmCapabilities`

Peers advertise their DM capabilities in signed capability adverts and on
agent cards (`dm_capabilities` member; a card predating the field means
legacy raw-QUIC-only):

| Field | Type | Meaning |
|---|---|---|
| `max_protocol_version` | u16 | Highest receive-path DM protocol the peer understands |
| `gossip_inbox` | bool | `true` = the peer subscribes to its gossip inbox and published a KEM key |
| `kem_algorithm` | string | `"ML-KEM-768"` |
| `max_envelope_bytes` | usize | Maximum accepted envelope size |
| `kem_public_key` | bytes | ML-KEM-768 public key (empty = unavailable, raw-QUIC fallback) |
| `digest_support` | bool | **v0.41 / issue #437**: `true` advertises verify/enforce support for the signed `RelayHeader.inner_digest` (`x0x-relay-hdr-v2`). Omitted when `false`, preserving byte-identical pre-#437 adverts |

Mixed-fleet behaviour (#448): a v0.40.x peer cannot verify a `digest_support:
true` advert after re-serialization and drops it (self-healing once both sides
upgrade); old→new *strict* durable DMs answer `409
recipient_ack_semantics_unavailable` until the old side upgrades. Plan
upgrades as a coordinated roll-forward.

### Durable send receipts (#1109)

A durable send that answers 504 (`outcome: "ack_unknown"`) did not learn the outcome. The recipient may hold the message. Do not resend a second copy to find out. Ask the daemon:

```
GET /direct/receipts/order-42?agent_id=8a3f...
```

```json
{
  "ok": true,
  "logical_id": "order-42",
  "agent_id": "8a3f...",
  "request_id": "5c1e...",
  "status": "delivered_late"
}
```

| `status` | Meaning |
|---|---|
| `delivered` | The recipient's v2 ACK arrived inside the send budget |
| `delivered_late` | The v2 ACK arrived after the send returned. The recipient holds the message |
| `pending` | A send is waiting, gave up with no ACK yet, or is held by the recipient pending owner approval (`reason: "queued_pending_approval"` and `hint`, retained for up to 7 days across restarts) |
| `unknown` | No record: no durable send under this id to this agent, or the record expired |
| `queued` | A [queued send](#queued-durable-send-1109) is held and not yet delivered. Survives a restart |
| `expired` | A queued send reached `deliver_until_ms` without a delivery, or no approval came for a send the recipient held (7 days, or dropped earlier at the 4,096 cap) |
| `failed` | A queued send got an error that a retry cannot repair, its recipient was blocked, or its harness recipient was removed. `error` has the `/direct/send` error code, for example `recipient_rejected`, or an outbox code: `recipient_blocked` or `recipient_removed`. When `error` is `recipient_rejected`, the receipt also includes the drop `reason` (for example `reject_unverified_sender` or `reject_blocked`; `queued_pending_approval` records `status: "pending"` instead) and `hint` when defined for that reason |
| `cancelled` | A queued send was cancelled with `DELETE /direct/receipts/:logical_id` |
| `delivered_late` (queued) | An ACK from the recipient agent, on a machine an attempt was sent to, for the only bytes ever attempted, arrived after the send ended as `expired`, `failed`, `cancelled` or `pending` (`queued_pending_approval`) |

The key is the pair (`logical_id`, `agent_id`), because a logical id is scoped to one recipient. Every durable send has a `logical_id`: the caller's, or the `auto:` id the daemon returned (#2378). A send with `require_durable_app_ack: false` cannot be queried. Pass optional `?wait=<secs>` (`x0x direct receipt <logical_id> <agent_id> --wait <secs>`, capped at `86400` s / 24 h) to wait reactively on the daemon without polling: the daemon subscribes to in-flight, late, and orphan ACK channels plus `direct_send.*` broadcasts before reading status, returns immediately when the status is already final (`delivered`, `delivered_late`, `expired`, `failed`, `cancelled`, or `unknown`), and returns HTTP 200 with `"timed_out": true` if the budget expires while the status is still `queued` or `pending` (the CLI prints the body and exits non-zero on `"timed_out": true`). Records of a synchronous send are kept in memory for 10 minutes after the send resolved or gave up, at most 4,096, oldest dropped first; a restart forgets them. The outcomes of a [queued send](#queued-durable-send-1109) survive a restart (see there). Only an `Accepted` v2 ACK from the exact recipient agent and machine counts. A malformed `logical_id` or `agent_id` answers 400 `invalid_logical_id` or `invalid_agent_id`. Decision: [A07](adr/consolidated/A07-r01-messages-receipts-history-and-retry.md) (amendment of 14 Nov 2026).

### Queued durable send (#1109)

A send that must reach a recipient that is offline, or has not yet advertised durable delivery, can be queued. Add `deliver_until_ms` (unix ms) and a `logical_id` to `POST /direct/send`:

```json
{"agent_id": "8a3f...", "payload": "aGVsbG8=", "logical_id": "order-42", "deliver_until_ms": 1795000000000}
```

The daemon runs the normal checks first (request fields, blocked contact 403, reserved gui-show and exec prefixes, payload size 413). Then it writes the send to `<data_dir>/direct_send_outbox.db` and answers at once:

```json
HTTP/1.1 202 Accepted
{"ok": true, "outcome": "queued", "logical_id": "order-42", "agent_id": "8a3f...", "request_id": "5c1e...", "deliver_until_ms": 1795000000000}
```

A worker sends the stored payload every 2 s pass that it is due, with the durable config and the same request id, so the recipient sees every attempt as one request. Results:

- Durable ACK: `delivered`. A late ACK of an earlier attempt for the same bytes also counts, and the payload is not sent again. Every receipt is bound to the BLAKE3 digest of the bytes it proves delivered; a receipt for other bytes under the same `logical_id` never settles a queued send.
- Before each attempt the daemon checks the recipient again. A blocked or revoked contact ends the send as `failed` with `recipient_blocked`, and blocking a contact through the contacts API removes its queued sends at once. Removing a local harness via `DELETE /owner/harnesses/:label` removes queued sends held for its sub-agent ID at once and settles them as `failed` with `recipient_removed`.
- A retryable error (`timeout`, `peer_likely_offline`, `peer_disconnected`, `receiver_backpressured`, `local_gossip_unavailable`, `recipient_undiscovered`, `recipient_ack_semantics_unavailable`, `recipient_key_unavailable`, `recipient_key_invalid`, `recipient_capability_pending`): the send stays queued and is tried again after 2, 5, 15, 45, 120, 300, 900, then every 1,800 s (±20% deterministic jitter, capped at `deliver_until_ms`). A cold recipient is held, not refused. While a recipient is judged offline, the first attempt after a daemon start is made at once and later probes run at most once per 1,800 s since the last real attempt to that recipient; for an unresponsive recipient the worker probes one due send per pass on a per-recipient backoff position (rotating by `next_retry_at_ms`) and bursts the rest once a send delivers.
- Any other error: `failed`, with that error code.
- The deadline passes: `expired`. No attempt runs past the deadline.

Rules:

- `deliver_until_ms` needs durable semantics and a `logical_id`, and must be in the future and at most 24 h ahead (see the 400 codes above).
- A second queued send with the same `logical_id`, recipient and payload answers the same 202 and stores nothing new. Its `deliver_until_ms` is the stored one. Other bytes than a held or delivered send under that key answer 409 `idempotency_conflict`.
- 202 means the send is written and the directory is synced. If the directory sync fails the answer is 503 `outbox_not_durable`; the send is held and may still go out.
- Retries run on a monotonic clock, so a wall-clock step does not stall them; the deadline uses the wall clock. After a restart held sends are spread deterministically over 0–30 s (capped at `deliver_until_ms`).
- Cancel a held send with `DELETE /direct/receipts/:logical_id?agent_id=<hex>` (`x0x direct cancel`). While an attempt is in flight, a cancel or a new send under that key answers 409 `send_in_flight`. Blocking the contact or removing its harness during an attempt records that attempt's outcome and the send is not tried again.
- A receipt answer for a queued or finished send includes `payload_digest` (hex BLAKE3 of the bytes the status is about). Compare it with the bytes you sent: the same `logical_id` can have been used for other bytes.
- Payloads are stored unsealed in `direct_send_outbox.db` (SQLite WAL, `synchronous=FULL`, `fullfsync=ON`, `checkpoint_fullfsync=ON`), with owner-only permissions (0600).
- Caps: 64 sends or 4 MiB per recipient, 1,024 sends or 32 MiB per daemon. A full outbox answers 429 `outbox_full`. The daemon also remembers at most 4,096 attempted `logical_id`s for 24 hours, or for up to 7 days while the recipient holds the message for approval (see the attempt record below). When held sends and attempt records together reach that number, a new queued send answers 429 `outbox_full`, so an attempt record is never dropped before its time.
- Read the outcome with [`GET /direct/receipts/:logical_id`](#durable-send-receipts-1109) (including `?wait=<secs>`) or subscribe to push events. `queued` is read from the outbox and survives a restart. `delivered`, `expired`, `failed` (with `error`) and `cancelled`, each with its `payload_digest`, are stored in `direct_send_outbox.db` alongside the outbox, kept 24 hours, at most 4,096, oldest dropped first, and loaded at start, so a receipt answers the same after a restart. Terminal `direct_send.delivered`, `direct_send.failed`, `direct_send.cancelled` and `direct_send.expired` events are also delivered to `[[notify.webhook]]` endpoints configured with `"direct_send"` and to `GET /rider/events` for the verified owning rider with `dm:send`. The `logical_id` and the verified rider `sub_agent_id` are stored with the outcome, so a late ACK after a restart still carries them; `logical_id` is `null` only for an outcome stored by an older daemon. A `pending` approval is kept 7 days from the first time the recipient held the send (a resend does not extend this) and has its own cap of 4,096; when either limit ends it, the outcome becomes `expired`. An approval that comes in the next 24 hours still turns it into `delivered_late`. On first startup after upgrading, any legacy `direct_send_outbox.json` and `direct_send_outcomes.json` sidecars are migrated once into `direct_send_outbox.db` and renamed to `.migrated-<ms>`. When an obligation expires and is durably committed as `expired`, the daemon emits a push `direct_send.expired` event on `GET /events`, `GET /direct/events`, `/ws` and `/ws/direct` (carrying identifiers, retry count, last error, and expiry timestamp, with no payload bytes). A `pending` approval that ends emits the same event with `reason` `approval_timeout` (7 days) or `approval_evicted` (the cap). An event sent while no client is connected is not repeated: after a reconnect, read the receipts of the sends you hold as `pending`.
- Before each attempt the daemon writes the digest of the bytes it is about to send under that `logical_id`. At the end of each pass it also writes the recipient machine each attempt was sent to (at most 4 machines per `logical_id`). A late durable ACK after a restart (when the send's own record is gone) settles a held send as `delivered` without another send only when all of these are true:
  - It comes from the send's recipient agent.
  - It comes from a machine written for that `logical_id`. An ACK from the same agent on another machine changes nothing.
  - Exactly one digest was ever attempted under that key, equal to the held bytes.

  After `expired`, `failed`, `cancelled` or `pending` (`queued_pending_approval`), the same ACK turns the outcome into `delivered_late` (with that digest) and emits a push `direct_send.delivered` event (`{"logical_id", "request_id", "agent_id", "status": "delivered_late", "late": true, "payload_digest", "delivered_at_ms"}`, with no payload bytes) on `GET /events`, `GET /direct/events`, `GET /ws`, and `GET /ws/direct`. When a late ACK settles an obligation that is still held in the outbox, the event carries `"status": "delivered"` and `"late": true`. If no machine was written (the record is older than this rule, the write failed, or the daemon stopped before the end of the pass), no late ACK settles the send, and a held send is sent again. Anything else changes nothing.
- Once bytes were attempted under a `logical_id`, other bytes under it answer 409 `idempotency_conflict` (for 24 hours, or up to 7 days while the recipient holds the first bytes for approval): the earlier bytes may have arrived.
- An outcome is written durably before the send leaves the outbox. If it cannot be written, the send stays held (a cancel answers 503 `outbox_not_durable`). The next pass writes that outcome again and makes no new attempt for those bytes. A restart forgets the unwritten outcome, and the send is then decided again.
- When a recipient's durable-capable capability advert, `PeerConnected`, or `AgentOnline` event arrives, its held sends become due at once and the next pass makes one real attempt regardless of the offline judgement (without resetting backoff; only a delivery or late ACK resets backoff for remaining held sends). One recipient is nudged at most once every 2 seconds, so wake churn does not resend faster than the first retry interval.
- A corrupt or unsupported-schema database (or a corrupt legacy sidecar during migration) is moved aside by appending `.corrupt-<ms>` (for example `direct_send_outbox.db.corrupt-<ms>`), and the daemon starts with an empty outbox. Non-corruption open errors (permission, I/O, or lock errors) keep the file in place; individually invalid or over-cap rows are skipped with a warning.

Decision: [A07](adr/consolidated/A07-r01-messages-receipts-history-and-retry.md) (amendments of 16 and 17 Nov 2026, and 9 Dec 2026).

### `/direct/events` SSE message shape

Direct messages arrive flat — no `data` envelope:

```json
{
  "sender": "8a3f...",
  "machine_id": "b2c4...",
  "payload": "aGVsbG8=",
  "content_type": "chat",
  "received_at": 1798645440123,
  "received_at_utc": "2026-12-30T15:44:00.123Z",
  "verified": true,
  "trust_decision": "Accept",
  "request_id": "0123...",
  "msg_id": "4567..."
}
```

`request_id` (32-hex sender request id) and `msg_id` (64-hex durable history
`msg_id`) are omitted when the delivery path has no id (for example, raw QUIC);
`history_direct_message` backfill events always carry `msg_id` and carry
`request_id` when the stored row recorded `logical_request_id`.

`content_type` classifies each payload as `"chat"`, `"file_transfer"`,
`"binary"`, or `"protocol/<kind>"` (`treekem_catchup`, `control_blob`,
`group_join`, `group_meta`, `file_chunk`, `group_public`, `kv_delta`, `exec`,
`ltc_card`, `voice_signaling`, `gui_remote`, `group_eviction`,
`group_recovery`, `report`, `a2a`, `typing`). Daemon-internal protocol frames (`"protocol/*"`)
are omitted by default on both `/direct/events` and `/ws/direct` (live and
`?backfill=N`); pass `?include_protocol=true` (CLI `--include-protocol`) with
the durable owner token to receive them. The parameter is ignored for browser
session tokens.

Backfill rows (`?backfill=N`, `history_direct_message` on `/direct/events` and
`direct_message` backfill frames on `/ws/direct`) also include an additive
`"direction": "inbound" | "outbound"` field taken from the stored history record
(so locally sent outbound rows, which have `verified: false` because their
provenance is `LocalSend`, are distinguished from received inbound rows). Live
`direct_message` frames omit `direction`, and all existing fields are unchanged.

Opt-in (issue #120): when the daemon sets `observed_prefix_enabled = true`
and the message arrived over the live point-to-point transport connection,
an `observed_origin` field is added — a coarse, masked origin token such as
`{"observed_prefix": "203.0.113.0/24", "direct": true, "cgnat": false}`
(`/24` IPv4, `/48` IPv6; `direct=false` marks a relayed observation; `cgnat`
marks RFC 6598 space). When the option is off (the default) the field is
entirely absent. The same optional field appears on `/ws` and `/ws/direct`
`direct_message` frames and on per-peer rows of `GET /diagnostics/dm`;
it is never gossiped, never announced, and never on `/peers`.

#### Typing indicators (#2879)

Typing indicators have two separate opt-ins. Both are off by default.

- **To send:** set `typing_indicators_enabled = true` at the top level of the
  daemon config, then call `POST /direct/typing`.
- **To receive:** open `/ws/direct?include_typing=true` (CLI
  `x0x ws direct --include-typing`).

```json
{"agent_id": "<64-hex>", "active": true}
```

`active` is optional and defaults to `true`. Send `false` when typing stops. A
success is `200 {"ok":true,"outcome":"sent"}`. It means that the frame was
written to the connection, not that the peer showed it.

An indicator travels only on a direct QUIC connection that is already open. The
daemon never dials for it, never sends it over gossip or a relay, and never
queues, acknowledges or stores it. Send it again every few seconds while typing
continues, and clear a received `active: true` after a few seconds without a
new one.

| Status | `error` | Cause |
|---|---|---|
| 403 | `typing_indicators_disabled` | The daemon did not opt in |
| 403 | `agent is blocked` | The recipient is a blocked contact |
| 409 | `recipient_capability_unavailable` | No current capability advert from the recipient |
| 409 | `recipient_upgrade_required` | The recipient's x0x does not support typing indicators (v0.68 or older) |
| 503 | `no_connectivity` | No open direct connection |

The receiving daemon forwards an indicator only from a verified sender that its
trust policy accepts:

```json
{"type":"direct.typing","sender":"<64-hex>","machine_id":"<64-hex>","active":true,"received_at_ms":1798243200000,"received_at_utc":"2026-12-26T00:00:00.000Z"}
```

`POST /direct/send` and the WebSocket `send_direct` command refuse a payload
that starts with `x0x-typing-v1\0`.

## Legacy MLS groups

Operational invariant (maintainer follow-up): legacy/raw `/mls/groups` helpers
must not expose usable key material or reactivate a withdrawn named group. A
named-group tombstone/terminality marker remains authoritative for group
terminality; this is a documented maintainer invariant, not a new low-level MLS
helper API. Every `/mls/groups*` route requires the durable API
token. A session token is refused before the body is read.

| Method | Endpoint | CLI | Purpose |
|---|---|---|---|
| POST | `/mls/groups` | `x0x groups create` | Create a legacy MLS group |
| GET | `/mls/groups` | `x0x groups list` | List groups |
| GET | `/mls/groups/:id` | `x0x groups get <group_id>` | Group details |
| POST | `/mls/groups/:id/members` | `x0x groups add-member ...` | Add a member |
| DELETE | `/mls/groups/:id/members/:agent_id` | `x0x groups remove-member ...` | Remove a member |
| POST | `/mls/groups/:id/encrypt` | `x0x groups encrypt <group_id> <payload>` | **Retired: `410 Gone` since v0.67.** Use `POST /groups/:id/secure/encrypt` |
| POST | `/mls/groups/:id/decrypt` | `x0x groups decrypt ... --epoch <n>` | **Retired: `410 Gone` since v0.67.** Use `POST /groups/:id/secure/decrypt` |
| POST | `/mls/groups/:id/welcome` | `x0x groups welcome <group_id> <agent_id>` | **Retired: `410 Gone` since v0.67.** Joiners of an encrypted named group get their Welcome from the admitting admin during the join |

### Retired encrypt, decrypt and welcome routes

These three legacy/demo routes did not provide real confidentiality. Since
v0.67 they answer `410 Gone` whether or not the group exists. The durable-owner
check still runs first, so a session token gets `403`.

```json
{
  "ok": false,
  "error": "legacy_mls_stub_retired",
  "detail": "..."
}
```

For encrypted messaging, create a named group with confidentiality
`mls_encrypted` (preset `private_secure`) and use
`POST /groups/:id/secure/encrypt`, `/groups/:id/secure/decrypt` or
`/groups/:id/secure/send` (CLI: `x0x group secure-encrypt`,
`x0x group secure-decrypt`, `x0x group send`).

## Named groups

| Method | Endpoint | CLI | Purpose |
|---|---|---|---|
| POST | `/groups` | `x0x group create <name> [--tag <tag>]` | Create a named group. Optional `tags` array (normalized lowercase `[a-z0-9_-]`, max 16 tags, 32 bytes each) publishes directory discovery tags |
| GET | `/groups` | `x0x group list` | List named groups |
| GET | `/groups/:id` | `x0x group info <group_id>` | Get group info (includes `tags`, `stable_group_id`, `state_revision`, `state_hash`, `prev_state_hash`). `membership_state` is `active`, `awaiting_keys` (a TreeKEM seat without local keys), `pending`, `pending_authority_commit` or `not_member`; `keys_state` is `ready`, `awaiting_keys` or `not_applicable` (see **Keys state**). When `membership_state` is `pending_authority_commit` or `awaiting_keys`, the response carries only `ok`, `group_id`, `stable_group_id`, `membership_state`, `keys_state`, `state_revision`, `state_hash`, and `prev_state_hash` (no `name`, `tags`, `roster_revision`, or `policy_revision`, preserving the #821 Hidden boundary). `own_join_request` is this daemon's own pending join request on the group, or its newest request when an admin rejected that one and this daemon has no seat, or `null`: `request_id`, `created_at` and `status` (`pending`, `refused` or `rejected`). When the group's authority refused the request (#1840), `refusal` gives `reason` (`stale`, `already_member`, `banned`, `pending_exists`, `invalid` or `unknown`), `retryable` and `refused_at` (Unix ms; the time this daemon received the refusal, not the time the authority refused). A refused request is not sent again. Cancel it before you file a new one. `retryable` is `true` only for `stale`: this daemon's copy of the group is not current, and a new request made from a current group card can succeed. When both daemons advertise `join_request_head_v1`, a `stale` refusal normally does not show here: the authority sends its current group state with it, this daemon signs the same request again over that state and offers it, and `status` stays `pending` (A08 amendment of 15 Nov 2026). If this daemon loses the stored refusal (its offer store is over its limit), `status` reads `pending` again |
| GET | `/groups/:id/members` | `x0x group members <group_id>` | List named-group members |
| POST | `/groups/:id/members` | `x0x group add-member <group_id> <agent_id> [--display-name <n>] [--key-package <b64>]` | Admin-authored member add (propagates to subscribed peers). `--key-package` carries the base64 TreeKEM key package required for direct adds to encrypted groups. `display_name` is always kept in the local roster; the `MemberAdded` event carries it only for a group that is neither `Hidden` nor `MlsEncrypted` (#2499) |
| DELETE | `/groups/:id/members/:agent_id` | `x0x group remove-member <group_id> <agent_id>` | Admin-authored member removal (propagates to subscribed peers) |
| POST | `/groups/:id/invite` | `x0x group invite <group_id>` | Generate a SIGNED invite link — v4 with the roster inline up to 20 Active+Banned members, v6 (content-addressed) past that; version 5 is reserved for the archived ADR 0112 addressed-invite design and is refused as unsupported. Body `{"expiry_secs":u64,"intended_joiner":"<64-hex agent id, optional>"}`. Home placements keep the 20 cap (an over-20-placement Home refuses at mint). Owner-axis (Home-capable) groups additionally require the durable owner's loaded user key (else 409 `owner_key_unavailable`). Typed 413 `invite_too_large` (per-field caps + final encoded size; rosters up to 20 Active+Banned members ride the link inline as v4; larger rosters mint a v6 link that carries the roster's content address — the joiner fetches the projection from the inviter as a single DM up to 128 entries or up to 8 chunks of 128 entries for 129..=1,024 entries when advertising `accepts_chunks`, #646 / A08 27 Nov 2026) and 429 `invite_cap_reached` (256 live unconsumed records/group). **Invites are single-use**: the link carries a one-time secret that the issuing daemon consumes on the first validated `MemberJoined` (before it publishes the authority-signed `MemberAdded`). A replay's fate depends on where it lands: after the authority validated the original join, a replayed secret is rejected `invite_secret_consumed` and never seated; if the authority has NOT validated yet (event still in flight, or it restarted first) the secret is unburned; a replay by an already-active member is refused earlier as an idempotent no-op (and a same-node duplicate join is an idempotent local success, #188); an addressed invite replayed by the wrong joiner is refused without consuming the secret. None of these paths proves YOUR seat — mint a fresh invite instead. `expiry_secs` only bounds how long an *unconsumed* invite stays valid |
| POST | `/groups/:id/stores` | `x0x group store create <GROUP_ID> <NAME>` | Open or idempotently re-open a creator-anchored group store: signed plaintext for `SignedPublic`, encrypted for `MlsEncrypted` GSS; current group policy gates writes |
| GET | `/groups/:id/stores/:app/legacy-imports` | `x0x group store legacy imports <GROUP_ID> <APP>` | List local legacy Wiki/Web snapshots with durable import and local sync-publication status (see [docs/legacy-compat.md](legacy-compat.md)) |
| POST | `/groups/:id/stores/:app/legacy-imports/:source_id` | `x0x group store legacy import <GROUP_ID> <APP> <SOURCE_ID>` | Import a reviewed local legacy Wiki/Web snapshot and offer its retained history for shared-space sync. Body: `source_digest` (required), `idempotency_key` (required). `413` (`... group image limit`) when the merged group image would pass the 16 MiB hard limit (#1118, #1970); nothing is opened, merged or written. A `PUT` past the 12 MiB soft limit is `507 store full` |
| GET | `/groups/:id/stores/:app/legacy-imports/:source_id` | `x0x group store legacy download <GROUP_ID> <APP> <SOURCE_ID>` | Download the exact reviewed legacy snapshot without changing it; `idempotency_key` query optional |
| POST | `/groups/join` | `x0x group join <invite> [--display-name <n>] [--home --owner <hex>] [--wait [--timeout <secs>]]` | Join via a signed v4 or v6 invite. Body `{"invite":..., "display_name":..., "mode":"group"|"home", "expected_owner_user_id":"<64-hex>"}`. A success body carries `join_state` (`active`, `awaiting_keys` or `pending_authority_commit`; a repeated join can also answer `pending` or `not_member`) and `keys_state` (see **Keys state**). A v6 (content-addressed) invite carries the base roster's root instead of the roster: after full invite authentication and before any local state, the joiner fetches the projection from the inviter (single DM up to 128 entries or chunked up to 1,024 entries when `accepts_chunks` is advertised) and admits it only when it re-derives the signed root; while no source answers, the join refuses with a retryable 503 `base_roster_unavailable`, and when the inviter answers that the invite's root is pruned (or the joiner does not advertise chunk support for a >128 roster) it refuses with a TERMINAL 409 `base_roster_pruned` (request a fresh invite); either way it installs or clears nothing (#646). Typed 409 refusals: `invite_unsigned` (pre-v4), `invite_signature_invalid`, `inviter_key_mismatch|revoked`, `invite_base_inconsistent`, `invite_owner_countersignature_missing|invalid`, `reseat_invite_outside_staging` (an ADR 0109 §3a re-seat invite: owner-axis policy, no inline owner key; it is valid only in the §3 staging join), `invite_not_addressed_to_me`, and the mode matrix `use_home_mode` / `pin_requires_home_mode` / `home_mode_requires_pin` / `invite_downgraded` / `owner_mismatch`; unknown mode 400 |
| POST | `/groups/:id/open-join` | `x0x group open-join <group_id> [--display-name <n>] [--allow-unproven-legacy] [--wait [--timeout <secs>]]` | Request authority-committed membership in a discovered `OpenJoin` + `SignedPublic`, non-Home group (A08 amendment of 27 Nov 2026). Body `{"display_name": "<optional, max 64 chars>", "allow_unproven_legacy": <optional bool, default false>}`. Verifies the cached/imported `GroupCard` signature, records bounded local consent (5-min TTL, max 64 pending; 429 `pending_open_join_cap`), and sends `JoinResultMessage::OpenJoinRequest` to the card's authority (`202 Accepted` `{ok, status: "requested", group_id, authority_agent_id, authority}`, or `200 OK` `already_member`). Legacy unproven cards or local stubs without a verified `creation_nonce` require `allow_unproven_legacy: true` (CLI `--allow-unproven-legacy`). The authority verifies non-banned/non-revoked status, commits a standard `MemberAdded`, and enqueues durable `PublicGroupBootstrap` delivery |
| GET | `/groups/:id/join-status` | `x0x group join-status <id> [--wait [--timeout <secs>]]` / `x0x group join <invite> --wait [--timeout <secs>]` | Pending-join status (#477, #2411, #2462). Optional query `?effective_keys=true` (or `1`) reports the effective state that `--wait` uses, see **Effective key state**. Body: `{join_state, membership_state, keys_state, pending_cause, local_wait, last_join_outcome}` where `join_state` is `pending_authority_commit`, `awaiting_keys` (the seat exists and the TreeKEM Welcome is not applied; `--wait` keeps waiting) or `idle`, `membership_state` is always present on 200 (`active`, `awaiting_keys`, `pending`, `pending_authority_commit`, or `not_member`, matching `GET /groups/:id`), `keys_state` is as in **Keys state**, and `last_join_outcome ∈ {refused(reason), timed_out(reason)}` (with optional `"rejected_reason": "<token>"` present ONLY when `reason == "authority_commit_rejected"`, otherwise omitted). After a terminal finalize removed the local stub the route returns **404 with `{error, last_join_outcome}`** (no `membership_state`, `pending_cause`, or `local_wait` key). Typed refusal reasons: `invite_secret_unknown`, `invite_secret_consumed`, `invite_role_exceeds_cap`, `invite_event_before_creation`, `invite_expired`, `invite_not_addressed`. ADR 0108 §8 (#1575): the **200** body always carries the `pending_cause` key (null unless `join_state` is `pending_authority_commit` or `awaiting_keys` and the joiner holds a verified `JoinPendingNotice`), holding `pending_cause {cause, raw_cause?, detail {count?, revision?, digests?}, issued_at_ms, signer_agent_id}`; a well-formed cause this build does not know shows as `unrecognized_cause` with the raw name in `raw_cause`, never a decode failure. A later Result or Refused replaces it. Cause `no_eligible_admin` (#2135): the inviter withholds the admission because verified revocations cover every admin seat (ADR 0110 §4); it grants nothing, and the joiner joins again once an admin is eligible or takes an invite to a re-created group. A joiner whose inviter is unreachable gets no such notice. **Local wait state (#2462):** the **200** body always carries `local_wait` (`null` unless `join_state == "pending_authority_commit"` and an in-memory attempt is active — lost on restart): `{cause, reason, since_ms, last_poll_ms, polls}` where `cause` is `awaiting_result` (initial, restored when a poll reaches the authority), `authority_unreachable` (after 3 consecutive failed polls), or `authority_commit_rejected` (an authority `MemberAdded` or state commit failed local apply or adoption; sticky until a later commit applies or the attempt ends); `reason` is non-null only for `authority_commit_rejected` from the closed token set `stale_revision`, `prev_hash_mismatch`, `unauthorized_signer`, `actor_not_authority`, `invalid_signature`, `invariant_violation`, `group_withdrawn`, `missing_target`, `state_hash_mismatch`, `roster_root_mismatch`, `group_id_mismatch`, `owner_certificate_evidence`, `unanchored_chain_gap`, `fork_quarantined`, `other`; `since_ms` resets whenever `(cause, reason)` changes. Timed-out reason precedence (#1640, #2462): (1) ADR 0107 fetch-only re-arm gives `rearm_original_result_unavailable`; (2) verified `pending_cause.cause` (`unrecognized_cause` for an unknown name); (3) `authority_commit_rejected` with `rejected_reason`; (4) Welcome artifact failure (`welcome_undeliverable` or `welcome_fetch_failed`); (5) keyless TreeKEM seat gives `welcome_undeliverable`; (6) `no_admission_result` (covers `awaiting_result` and `authority_unreachable`). An attempt that ADR 0109 S3 holds reports reason `adr0109_recovery_held`, not a bare `timed_out`. A different invite while a join is pending returns 409 `join_already_pending` from `POST /groups/join` |
| PUT | `/groups/:id/display-name` | `x0x group set-name <group_id> <name>` | Set the local agent's own display name. Body `{"name":"<display name>"}`. Requires an active seat in the group, any role, on any token class. The label is local, so there is no Home durable fence. The name is not part of the signed roster |
| PATCH | `/groups/:id` | `x0x group update <group_id>` | Update name/description (admin-authored) |
| PATCH | `/groups/:id/policy` | `x0x group policy <group_id>` | Update group policy (admin-authored). Changing a group to `mls_encrypted` after creation is not supported (the group was not created `mls_encrypted`); transitioning directly or via `private_secure` / `public_request_secure` is rejected with `422` (`{"ok": false, "error": "...", "reason": "confidentiality_upgrade_unsupported"}`) before mutating state, sealing, or publishing `PolicyUpdated`; create a new `private_secure` group and invite members instead |
| PATCH | `/groups/:id/members/:agent_id/role` | `x0x group set-role <group_id> <agent_id> <role>` | Assign `admin` or `member` (admin-authored) |
| POST | `/groups/:id/members/:agent_id/certificate/rebind` | `x0x group rebind-certificate <group_id> <agent_id> [--certificate <b64>]` | Self-rebind this agent's renewed certificate into its own seat (ADR 0110 §4a). See [Certificate rebind](#certificate-rebind-adr-0110-4a) |
| POST | `/groups/:id/ban/:agent_id` | `x0x group ban <group_id> <agent_id>` | Ban a member (admin-authored) |
| DELETE | `/groups/:id/ban/:agent_id` | `x0x group unban <group_id> <agent_id>` | Unban a member (admin-authored) |
| POST | `/groups/:id/members/:agent_id/reseat` | `x0x group reseat <group_id> <agent_id> --reason <text> --basis <json>` | **ADR 0109 §3**: re-seat a forked or removed node by hand. See [Ownerless attestation and re-seat](#ownerless-attestation-and-re-seat-adr-0109-s3) |
| GET | `/groups/:id/recovery` | `x0x group recovery <group_id>` | **ADR 0109 §8**: this node's `recovery` object, the sidecar file, and on an admin the pending requesters and issued re-seats |
| GET | `/groups/:id/requests` | `x0x group requests <group_id>` | List join requests. Requires a local admin seat. Token class: [join-request admin](#authentication-and-token-classes) (#1347). A session token is accepted, except on a Home or an `OwnerCertified` group, which needs the durable API token |
| POST | `/groups/:id/requests` | `x0x group request-access <group_id> [--message <text>] [--wait [--timeout <secs>]]` | Submit a join request. `201` means the request is stored locally and will be offered to the group's authority; it does not mean the authority took it. Read `own_join_request` on `GET /groups/:id` for a later refusal (#1840) |
| POST | `/groups/:id/requests/:request_id/approve` | `x0x group approve-request <group_id> <request_id>` | Approve a join request (admin-authored). Same token class as the list (#1347) |
| POST | `/groups/:id/requests/:request_id/reject` | `x0x group reject-request <group_id> <request_id>` | Reject a join request (admin-authored). Same token class as the list (#1347) |
| DELETE | `/groups/:id/requests/:request_id` | `x0x group cancel-request <group_id> <request_id>` | Cancel your own pending request. An owner credential (session or durable) is enough; the request must belong to this daemon |
| GET | `/groups/:id/state` | `x0x group state <group_id>` | **Phase D.3**: inspect the signed state-commit chain |
| GET | `/groups/:id/state/commits` | `x0x group state-commits <group_id>` | **issue #111**: read retained state-commit history (members only, paged) |
| POST | `/groups/:id/state/seal` | `x0x group state-seal <group_id>` | **Phase D.3**: advance the chain + republish signed card |
| POST | `/groups/:id/state/withdraw` | `x0x group delete <group_id>` | **Phase D.3**: any admin permanently deletes the group with a signed terminal withdrawal |
| POST | `/groups/:id/quarantine/clear` | `x0x groups quarantine clear <group_id> [--force --reason <REASON>]` | **ADR-0064 slice 3**: manually clear the LOCAL fork-quarantine marker (`:id` accepts either the roster map key or the group's stable id). Requires the durable API token. On a node holding the group's owner USER key (no flags needed; the endpoint mints+verifies a fresh quarantine-clear attestation over the current head) or `force=true` with a non-empty `reason`; typed 409 (`owner_key_unavailable`/`force_required`) otherwise; 409 when no marker is set. After the clear, an S4 row that waited as `waiting_for_fork_resolution` drops its saved removal or crypto-only exclusion unpublished when it met a competing exclusion, and completes from the local chain; a row held only by an unrelated conflict resumes its delivery (#2135) |
| POST | `/groups/:id/send` | `x0x group send <group_id> <body> [--kind chat\|announcement] [--thread-root <id>] [--reply-to <id>] [--mentions <hex>...] [--delegation-digest <hex>]` | **Phase E**: publish a signed message to a `SignedPublic` group (`--mentions` routes structured ADR-0040 mentions daemon-side; `--delegation-digest` authorizes send-as attribution). The CLI `x0x group send` also supports `MlsEncrypted` spaces by routing `body` and `--mentions` to `POST /groups/:id/secure/send` (rejecting `--kind`, `--thread-root`, `--reply-to`, and `--delegation-digest`) |
| POST | `/groups/:id/delegate` | `x0x group delegate <group_id> --to-agent … --scope … --expiry-ms …` | Issue a signed delegation (ADR-0040; effective on durable history commit). **ADR-0066 §3b**: 409 `fork_quarantined` while the group is fork-quarantined — refused before anything is signed, committed or published |
| GET | `/groups/:id/delegations` | `x0x group delegations <group_id>` | List effective delegations re-derived from durable history. **ADR-0066 §3b**: keeps serving while fork-quarantined, with `fork_quarantined: true` and a `fork_quarantine` object added to the response |
| GET | `/groups/:id/messages` | `x0x group messages` | **Phase E**: retrieve cached public messages (non-members on Public read). For a group with no local record the read starts a listener on the supplied id. At most 64 such listeners run, with no eviction until a restart; past that the read starts none and still serves stored history with 200, or answers typed `429` `public_listener_cap` when it has nothing to serve (import the card or join the group, or restart). The CLI `x0x group messages` also supports `MlsEncrypted` spaces by resolving `stable_group_id` via `GET /groups/:id` and reading `LocalAppDecrypt` records from `GET /history?scope=group:<stable_group_id>` (`--limit`, `--before` on message timestamp; rejects `--thread-root`) |
| GET | `/groups/discover/nearby` | `x0x group discover-nearby` | **Phase C.2**: presence-social browse of PublicDirectory groups |
| GET | `/groups/discover/subscriptions` | `x0x group discover-subscriptions` | **Phase C.2**: list active shard subscriptions |
| POST | `/groups/discover/subscribe` | `x0x group discover-subscribe` | **Phase C.2**: subscribe to a tag/name/id shard |
| DELETE | `/groups/discover/subscribe/:kind/:shard` | `x0x group discover-unsubscribe` | **Phase C.2**: unsubscribe from a shard |
| GET | `/groups/discover` | `x0x group discover [--q <q>] [--tag <tag>...] [--limit <n>] [--after <group_id>]` | **Phase C.2 / #2411**: list locally known discoverable groups (`{"ok": true, "groups": [...], "next_after": "<group_id>" \| null}`), ranked by tier (`held` → `contacts` → `genesis-proven` → `unproven`), with deterministic tie-breaking (`revision` desc, `group_id` asc). Blocked card signers and blocked owners stay in Tier 3, and `owner_agent_id` matches contacts only when the card trust is `OwnerSigned` or `Delegated`. When `limit` is omitted, Tier 3 entries are capped at `100` (higher tiers remain uncapped). Legacy global-topic publishing is off by default (`legacy_group_discovery_publish = true` re-enables it in `config.toml`). Optional query filters: `q` (case-insensitive substring match on name, tags, or `group_id`), repeatable `tag` (up to 16 raw values, trimmed and lowercased, deduplicated, combined with AND by exact match against normalized card tags; combined with `q` by AND), `limit` (`1..=500`; `next_after` is set to the last returned `group_id` when `limit` or the unbounded Tier 3 cap cuts the list short), and `after` (exclusive `group_id` cursor applied before the unbounded Tier 3 cap; returns `409 Conflict` with `{"ok": false, "error": "stale_cursor"}` when the cursor is no longer present). Unknown query parameters are ignored. Returns 400 with `reason`: `duplicate_param` (repeated `q`, `limit`, or `after`), `too_many_tags` (>16 raw `tag` values), `invalid_tag` (empty or >32 bytes after trim), or `invalid_limit` (`limit` outside `1..=500`). A group whose durable store write is held back (#1570) is listed by its cached card only. If no card is cached, or the cached card has expired, the group is not listed until the write lands. A card expires when its `expires_at` has passed. This node signs cards with a 24 h TTL. An imported card keeps the TTL its signer set |
| GET | `/groups/cards/:id` | `x0x group card <group_id>` | Fetch a single group card. For a group whose durable store write is held back (#1570), the cached card is served. If no card is cached, or the cached card has expired, the route answers 404 `card not found` until the write lands. A card expires when its `expires_at` has passed. This node signs cards with a 24 h TTL. An imported card keeps the TTL its signer set. Optional fields: `delegation` (owner-signed `CardDelegation` proof authorising a non-owner admin to publish cards while the owner is offline; omitted on owner-signed, withdrawn, or `OwnerCertified` cards) and `delegation_floor` (owner-signed minimum `granted_at_revision` for delegations, `> 0` and `<= revision`, covered by the v3 card signature; omitted when no floor is active) |
| POST | `/groups/cards/import` | `x0x group card-import` | Import a group card into local cache. Authority or revision conflicts answer `409` with `{"ok": false, "error": "card is not signed by an authority of the group already known to this node", "detail": "<reason>", "hint": "wait for the group owner to come online, or import a currently valid delegated card from an authorised admin"}`, where `detail` is one of `authority_unknown`, `delegation_invalid`, `delegation_expired`, `delegation_floored`, `revision_step`, or `revision_ceiling` |
| POST | `/groups/:id/secure/encrypt` | `x0x group secure-encrypt <group_id>` | Encrypt content with the group's shared secret (member-only) |
| POST | `/groups/:id/secure/send` | `x0x group send <group_id> <body>` (encrypted Spaces), `x0x harness send`, `x0x mcp` | Encrypt and ML-DSA-65-sign a `SecureGroupWireFrame` onto `x0x.group.<stable_id>.secure.v1`; receiving daemons decrypt verified messages into `/history` |
| POST | `/groups/:id/secure/decrypt` | `x0x group secure-decrypt <group_id>` | Decrypt content with the group's shared secret (member-only, epoch must match) |
| POST | `/groups/:id/secure/reseal` | `x0x group secure-reseal <group_id>` | Re-seal the current group shared secret to a named recipient (`SecureShareDelivered`-format envelope). The envelope is returned to the caller; this call delivers and installs nothing. A #1578 keyless survivor's hold ends only when a sealed share of the held epoch, or a later one, is delivered and installs on it — the S4 delivery's own re-seal (after the seat leaves and re-joins with a verified KEM binding) or the next rotation do that on their own |
| POST | `/groups/secure/open-envelope` | `x0x group secure-open-envelope` | Open a `SecureShareDelivered` envelope with this daemon's KEM key. Requires the durable owner API token; session and rider credentials receive typed `403` before JSON parsing |
| DELETE | `/groups/:id` | `x0x group leave <group_id>` | Leave the group by self-removing, for any rank. A sole-member leave deletes the group (`{"ok":true,"deleted":...}`); otherwise the last admin is blocked — promote another admin first or use `x0x group delete`. When this daemon is not an active member of a stored Space, the durable API token forgets it locally (`{"ok":true,"left":...,"local_only":true,"forgotten":true}` with optional `pending_request_open` and `cleanup_incomplete`, sending nothing to the group), while session tokens receive `403` `durable_token_required` |

### Encrypted Spaces: GUI vs CLI/MCP two-channel split

An encrypted named Space (`MlsEncrypted`) has two separate chat channels that do not see each other. Neither channel raises an error when the other side sends:

- **Web app (`x0x gui`)**: encrypts each message via `POST /groups/:id/secure/encrypt` and publishes `{v:1, enc:true, ciphertext_b64, ...}` on the Space chat topic. Receiving GUI clients decrypt each message via `POST /groups/:id/secure/decrypt`.
- **CLI and MCP (`POST /groups/:id/secure/send`, used by `x0x group send`, `x0x harness send`, and `x0x mcp`)**: encrypts and ML-DSA-65-signs a `SecureGroupWireFrame` on `x0x.group.<stable_id>.secure.v1`. Receiving daemons verify membership and signatures, then decrypt plaintext into local `/history` (read by `x0x group messages` and `/rider/inbox`).

**Guidance:** Pick one channel per encrypted Space (either all web app or all CLI/MCP). Unifying both onto one encrypted Space channel is planned for a later release.

### `POST /groups/secure/open-envelope` — owner envelope diagnostic

This production diagnostic requires the durable owner API token. A valid
browser session or rider credential receives a typed `403` before the request
body is parsed. Missing or invalid credentials still receive `401`. The handler
also checks durable-owner authority before it uses the envelope or daemon key.
The GUI diagnostic uses its owner-token prompt for this request.

An owner credential authorizes an attempt; it does not make an invalid envelope
valid. Existing envelope decoding, recipient-key checks and withdrawn-group
refusals still apply. This operation does not grant membership, select a new
recipient, install a group secret, or establish historical-key entitlement.

### `POST /groups/:id/stores` — group store

This bearer-authenticated owner route accepts either the durable API token or a
session token. Rider tokens cannot reach it, with one exception (issue #1094,
ADR 0075 decision 5): a rider whose token carries `scratch:read_write` may open
the `scratch` store of a group in its grant list — any other name, scope or
group answers `403` before any store state changes. A rider store grant
(#2878) does not reach this route. For
`MlsEncrypted` groups the daemon's own agent must be an active member. For
`SignedPublic` groups, public-read policy permits nonmembers to open and read;
members-only read policy requires an active member. Writes always follow the
current group role and write policy.

The body is `{"name":"<store name>"}`. The name is trimmed and must remain
non-empty. Store identity and topic are deterministic from the group's stable
id plus that name, and ownership is anchored to the group creator. An active
`SignedPublic` group gets plaintext records signed by current writers under its
current roster and policy. An active `MlsEncrypted` group gets encrypted GSS
records. A TreeKEM-plane group gets records sealed under the group's TreeKEM
key; the daemon must hold the group's ratchet, else the route answers `409`
("TreeKEM ratchet unavailable").

A member that joins a group does not get the group's stores registered
automatically: a store appears in `GET /stores` only after this route (or
`POST /stores`) opens it on that daemon. After a join completes, the joiner
runs `x0x group store create <GROUP_ID> <NAME>` with the same name to bind
the store locally. The call is idempotent.

A new local store returns `201`; an already-open store returns `200` with the
same identity. Both responses contain:

```json
{
  "ok": true,
  "id": "<topic>",
  "store_id": "<hex store id>",
  "group_id": "<stable group id>",
  "topic": "<topic>",
  "policy": "encrypted",
  "epoch": 42,
  "checkpoint_available": false,
  "ownership": {
    "owner": "<hex group creator agent id>",
    "policy": "encrypted",
    "version": 0,
    "policy_version": 0,
    "ownership_status": "anchored",
    "announced_owner": null,
    "durability_degraded": false
  }
}
```

The create is idempotent for the same stable group id and trimmed name, and
concurrent opens are serialized. `400` covers an empty name or an incompatible
confidentiality/secure plane; `403` covers a non-member (and middleware-denied
riders); `404` means the group is absent; `409` means the group is withdrawn or
a **new** store cannot obtain the local shared secret; `500` covers opening or
persisting the local subscription registration.

For an **existing** handle, unavailable secure context does not produce `409`:
the route returns `200` metadata with `epoch: 0`. That response, and metadata
such as `checkpoint_available` or `ownership`, does not establish that the
store is ready to encrypt, publish, replicate, or read data. Treat it as an
identity/registration response; prove operational readiness with the relevant
store operation and its result.

### `GET /groups/:id` — `invite_lineage`

Alongside `name`, `policy`, `roster_revision`, `members`, `withdrawn` and
`home`, the group-info response carries `invite_lineage`: the local
invite-seat provenance for a group this daemon joined via a signed invite
(#468 A5). It is `null` for groups this daemon created or was added to
directly.

```json
"invite_lineage": {
  "base_revision": 3,
  "base_hash": "<hex state hash the invite committed to>",
  "base_roster_root": "<hex roster root over the invite's projection at base_revision>",
  "seated_at_revision": 4,
  "corroborated": false,
  "fork_evidence": {
    "revision": 3,
    "state_hash": "<hex of the alternate commit>",
    "committed_by": "<64-hex admin agent id>",
    "observed_at_ms": 1788091312000
  }
}
```

- `seated_at_revision` is **absent while the join is pending** — the stub
  exists locally but this daemon's own `MemberAdded` seat has not been
  observed in the chain yet.
- `corroborated` — the seat was confirmed by a verified owner head
  attestation (across-gap adoption under an `OwnerCertified` policy).
- `fork_evidence` — absent until the first COMPLETE authenticated fork
  (an alternate commit at a retained revision, signature-verified, committed
  by an active admin in the retained base roster); first evidence wins and
  replays do not overwrite it.

### Revocation eviction (ADR 0110, S4)

When a member's agent is revoked, its selected certificate expires
(`OwnerCertified` groups), or it leaves while its TreeKEM leaf is still in
the tree, the daemon opens one obligation for that (group, member). The
lowest eligible admin on the roster does the exclusion first. The other
admins wait for their ranked fallback time. These fields show the work and
every wait. A wait always names its cause; it does not stop silently.

`GET /groups/:id` adds four fields:

```json
"revocation_evictions": [
  {
    "target": "<64-hex agent id>",
    "phase": "pending",
    "triggers": ["agent_revocation", "self_leave", "certificate_expiry"],
    "termination_cause": null,
    "designated_admin": "<64-hex agent id>",
    "fallback_ranks": ["<64-hex agent id>"],
    "waiting": {
      "cause": "waiting_for_designated_admin",
      "named": ["<64-hex agent id>"],
      "designated_admin": "<64-hex agent id>",
      "detail": "rank",
      "remaining_ms": 9000
    },
    "queued_requests": [{"request": "remove", "queued_at_unix_ms": 1788091312000}],
    "observed_at_unix_ms": 1788091300000,
    "result_head": null,
    "result_epoch": null,
    "receiver_upgrade_members": [
      {
        "cause": "waiting_for_receiver_upgrade",
        "agent_id": "<64-hex agent id>",
        "gap_revision": 12,
        "advert": "lacking"
      }
    ]
  }
],
"revocation_eviction_store": {
  "state": "ok",
  "file": "revocation-evictions.evs",
  "detail": null,
  "rebuilt_from": []
},
"admin_availability": null,
"certificate_evidence_waits": [
  {
    "cause": "waiting_for_certificate_evidence",
    "agent_id": "<64-hex agent id>",
    "certificate_digest": "<hex digest>"
  }
]
```

- `phase` — `pending`, `prepared`, `committed_delivery_pending`, `complete`
  or `terminated`. `termination_cause` is `group_deleted`,
  `certificate_valid` or `creator_seat_exempt` for a `terminated` row.
  `creator_seat_exempt` ends an expiry row that names the group's creator
  (#1023). The row was opened by an earlier build; no new creator row can
  open, because the creator's own expired certificate does not make it
  eviction-eligible.
- `waiting.cause` — one of:
  - `waiting_for_designated_admin` — another admin is designated. `detail`
    is `rank` (this node waits for its fallback time, `remaining_ms`) or
    `designated_admin_unsupported` (the designated admin's advert lacks
    `eviction_handoff_v1`).
  - `unresolved_designated_admin` — this node's own hand-off dispatch
    against the designated admin completed without an exchange with it
    and without a definitive routing or eligibility failure (ADR 0110
    §2). The outcome is recorded per attempt when the dispatch
    completes, and the outcome-bearing records (`unresolved`,
    `unsupported`) survive a restart until W ends or the designation
    changes, when the daemon drops them. The cause shows while the
    designated window W runs — L171: it "preserves priority through W,
    not forever" — so a rank whose fallback time is later (W + Δ and
    on) keeps the plain `waiting_for_designated_admin` for the rest of
    its stagger wait. The cause also stops when the designation
    changes or the row reopens, completes or terminates; the dispatch is not
    retried, and a later hand-off receipt does not rewrite the outcome.
    `detail` is `rank` with `remaining_ms`, like the plain wait. A
    definitive failure is not this cause: it keeps
    `waiting_for_designated_admin` with the
    `designated_admin_unsupported` detail once the row has dispatched
    (a verified advert that lacks `eviction_handoff_v1`, or the
    transport's refusal for that lack). A definitive policy refusal is
    not this cause either: it keeps the plain
    `waiting_for_designated_admin` with `detail: "rank"`. Two refusals
    count. The first is the designated admin's trust policy that rejects
    this node. The second is this node's pairing policy that denies the
    designated admin's machine in the pre-send check of the direct send.
    A pairing denial on the raw-QUIC or DM-registry path is reported as
    a peer that is not verified, with no policy reason. That outcome is
    `unresolved`, and it is stored, like any other failed send.
    The manual remove/ban/seal 202 keeps its documented
    `waiting_for_designated_admin` answer (ADR 0110 §2's ADR 0016 §6
    amendment).
  - `local_committer_ineligible` — this admin may not seal (demoted,
    removed, revoked, left, or its own certificate expired).
  - `waiting_for_durable_intake` — the obligation is not on disk yet; the
    daemon retries. When the obligation file runs memory-only, a
    revocation waits here until the revocation store holds it on disk.
  - `waiting_for_head_sync` — a catch-up round must finish first (for
    example after a restart). A holder can be far behind: this node cannot
    link its reported head through the retained commit log, and its
    reported `responder_state_revision` is below the log's retained floor.
    Such a holder adds no conflicting-head evidence and clears its earlier
    evidence. It does not confirm the round. A head at or above the floor
    that this node cannot link still counts as conflicting (#1597 item 5b).
    `responder_state_revision` is an optional field of the peer-to-peer
    TreeKEM catch-up answer, not a REST field. It gives the revision of
    the saved head in `responder_state_hash`. An old peer omits it and
    keeps the old rule.
  - `waiting_for_member_key_package` — the TreeKEM removal needs the
    member's KeyPackage; the daemon asks for it.
  - `waiting_for_fork_resolution` — a competing branch exists. A saved
    exclusion is kept as evidence and is not published. A verified
    competing certificate rebind on the same parent is kept the same way;
    the applied rebind retains the certificate it displaced, so the
    competing one stays verifiable (#1650). The retained evidence is
    capped per group; a sibling whose displaced certificate was evicted
    again records nothing.
  - `waiting_for_receiver_upgrade` — the crypto-only exclusion of a member
    that already left is held. `named` lists each Active member whose
    current verified advert lacks `crypto_exclusion_v1`. The hold ends when
    each one upgrades, stops being Active, or its advert expires.
  - `waiting_for_eligible_admin_revocation` — every Admin-or-higher seat is
    revoked; `named` lists them.
  - `waiting_for_active_admin` — the roster has no Active admin.
  - `waiting_for_admin_certificate_renewal` — every other admin's
    certificate is expired.
  - `waiting_for_certificate_expiry` — the local clock is not past the
    certificate's signed `not_after` yet.
  - `waiting_for_host_commit` — an upgrade trial is running.
  - `rebuilding_obligation_store` — the `.evs` file is being rebuilt.
- `receiver_upgrade_members` — on the admin that committed a crypto-only
  exclusion: each Active member that could not take it yet. `advert` is
  `lacking` (its current verified advert lacks `crypto_exclusion_v1`; it
  stays stranded until it upgrades) or `unknown` (no current verified
  advert; the daemon asked for a refresh). `gap_revision` is the revision
  it cannot cross.
- `revocation_eviction_store.state` — `ok`, `rebuilt`,
  `sidecar_unavailable`, `sidecar_newer_format` or
  `sidecar_quarantine_failed` (ADR 0108 §5a).
- `admin_availability` — `null` while an eligible admin exists. When
  verified revocations cover every Admin-or-higher seat:
  - `OwnerCertified` groups:
    `{"state": "waiting_for_eligible_admin_revocation", "revoked_admins": [...], "exit": "owner_recovery"}`.
  - Other groups, after a catch-up round:
    `{"state": "group_admin_revoked", "revoked_admins": [...], "exit": "group_admin_revoked", "recreate_offer": {"members": [...], "name": "...", "policy": {...}}}`.
    The group stays readable. To continue, a member makes a new group with
    the existing create API and invites the listed members.
  - In the `OwnerCertified` case the object also has `owner_recovery`:
    `null`, or `{"owner", "promoted_member", "receiver_upgrade_members"}`.
    On the owner's node, `owner` is
    `{"state": "waiting_for_recovery_member" | "waiting_for_receiver_upgrade", "promoted_member", "mandate_id", "parent_head", "advert"}`
    until the promoted member commits. On the promoted member,
    `promoted_member` is `{"state", "named", "parent_head"}`; `state` is
    `mandate_received`, `waiting_for_receiver_upgrade` (the D76 hold:
    `named` lists each member the frame will be written to whose current
    advert lacks the frame's bit, and `capability` is `owner_recovery_v1`,
    or `owner_recovery_v2` when the recovery needs the V2 body because it
    excludes the held creator's leaf or removes two or more leaves; #2139.
    Revoked and expiry-due seats are never written the frame and never hold
    it. Nothing is committed while it holds, and V1 is never sent instead of
    a needed V2), `recovery_commit_failed` (#2139: an attempt failed after
    its checks, for example no TreeKEM group loaded or a seal failure; it is
    retried and the daemon log names the cause),
    `waiting_for_member_key_package`, `waiting_for_member_eviction`
    (#1973: the recovery seal was refused),
    `waiting_for_creator_certificate_renewal` (#2120: the creator's own
    committed certificate is expired and holds the seal; `named` lists the
    creator and the object has `"remedy": "owner_recertifies_creator"`.
    While a digest announced for the creator is still being fetched, the
    state stays `mandate_received` for 300 s from the first such refusal) or `recovery_not_needed` (the
    named revocation records have not arrived yet).
    `waiting_for_member_eviction` appears only here, in
    `promoted_member.state`; no obligation row emits it, and its only
    producer is the recovery's own wait. `named` lists each seated
    member that still needs its own eviction and rekey under the admin
    the recovery seats. The recovery commit tolerates seated revoked
    non-admin members; each keeps its own eviction. When an unrelated
    seat's grace or digest-pending hold is what refuses the seal,
    `named` still lists the failing seats, not the hold. The wait
    clears when the hold ends. After the commit,
    `receiver_upgrade_members` lists the stranded members with
    `gap_revision`, `advert` (`lacking` or `unknown`) and `capability` (the
    frame's bit). A member with no current advert is stranded, not a hold:
    when it upgrades, the delivery round or its catch-up request writes it
    the frame. On a node whose own seat a V2 recovery excluded,
    `owner_recovery.local_seat` is `{"state": "excluded_by_owner_recovery",
    "result_head", "remedy": "admin_removes_then_local_leave_and_new_invite"}`
    (restored after a restart from the durable received frame). In that
    state `DELETE /groups/:id` answers `{"ok": true, "left", "local_only":
    true, "excluded_by_owner_recovery": true}`: it drops only the local copy
    and seals nothing. After an admin's removal of the seat, a fresh invite
    starts an ordinary join; the admission is the existing join path, and
    the owner must re-certify the creator first (an owner-certified add
    needs a valid certificate). A named invite (`POST /groups/:id/invite`
    whose intended joiner is an agent whose seat is still Active with no
    leaf) answers 409 `{"ok": false, "error": "remove_leafless_seat_first",
    "agent_id"}`. An open invite mints normally; the creator's join on it
    before the removal meets the inviter's existing already-a-member
    refusal, and it can join again after the removal.

**Operator procedure: an Active seat with no TreeKEM leaf (#2197).** An
`OwnerRecoveryV2` that excludes the creator leaves its seat Active with no
TreeKEM leaf. Nothing gives that seat a leaf again. The only way back is
these steps, in this order (decided by David, 25 Nov 2026, option D on
#2197):

1. **An admin removes the seat.** `DELETE /groups/:id/members/:agent_id`
   (CLI `x0x group remove-member`). Do not ban it: a ban is also
   roster-only here, but this procedure brings the agent back. For a seat that provably has no leaf the
   daemon makes this roster-only: no TreeKEM commit and no epoch change;
   the reply carries `"roster_only": true`. A member whose current advert
   lacks bit 23 holds it (409 `waiting_for_receiver_upgrade`, see the
   table below).
2. **The owner re-certifies the creator's agent.** The new certificate
   must be valid before the join, because an owner-certified add needs a
   valid certificate. On the creator's own node, `DELETE /groups/:id`
   (`x0x group leave`) drops its local copy of the group; in the
   `excluded_by_owner_recovery` state it seals and publishes nothing.
3. **An admin sends a fresh invite and the creator joins as a new
   member.** `POST /groups/:id/invite` (`x0x group invite`; the REST body
   can name the agent with `intended_joiner`), then `POST /groups/join`
   (`x0x group join`) on the creator's node. This is the ordinary join
   path. A named invite minted before step 1 answers 409
   `remove_leafless_seat_first`.

What is lost: the old seat. The creator comes back as a new member with a
new leaf, so it holds only the epochs from its re-admission on, and none
of the epochs it missed while it had no leaf.

What does not exist:
- **A re-seat of the Active seat.** `POST /groups/:id/members/:agent_id/reseat`
  (ADR 0109 §3, `x0x group reseat`) refuses a subject that is Active with
  409 `subject_active`. An earlier note that the creator "re-joins by itself
  through the ADR 0109 re-seat path" was wrong.
- **A self re-join.** saorsa-mls 0.3.10 has no external commit, so a node
  with no leaf cannot add itself to the tree.

**New status codes.**

| Route | Status | Body |
|---|---|---|
| `DELETE /groups/:id/members/:agent_id`, `POST /groups/:id/ban/:agent_id`, `POST /groups/:id/state/seal` | `202 Accepted` | `{"ok": true, "queued": true, "status": "waiting_for_designated_admin", "group_id", "target", "request": "remove" \| "ban" \| "seal", "waiting": {"cause", "designated_admin", "detail": "rank", "local_rank", "remaining_ms", "fallback_at_unix_ms"}}`. The target has an open obligation and this admin's fallback time has not come. The request is queued. It does not rekey early. |
| `DELETE /groups/:id/members/:agent_id`, `POST /groups/:id/ban/:agent_id`, `POST /groups/:id/state/seal` | `202 Accepted` | `{"ok": true, "queued": true, "status": <cause>, "group_id", "target", "request", "waiting": {"cause"}}` with cause `waiting_for_head_sync`, `waiting_for_durable_intake` or `local_committer_ineligible`. This admin is designated or past its fallback time, but the S4 evaluation does not let it seal yet. The daemon checks again under the group's membership lock, just before any change. The request is queued. Nothing is sealed from a stale head. |
| `DELETE /groups/:id/members/:agent_id`, `POST /groups/:id/ban/:agent_id` (TreeKEM group, a seated target whose committed KeyPackage provably names no leaf in this node's tree, such as a creator an owner recovery V2 excluded; #2197) | `200 OK` / `409 Conflict` | The removal or ban is roster-only: no TreeKEM commit, no epoch or binding change. The removal answers the usual body with `"roster_only": true` and no `epoch`, and its `MemberRemoved` event carries `target_key_package_b64` (the target's committed KeyPackage; receivers accept it only when it hashes to the committed hash); the ban answers `{"ok": true, "revision", "roster_only": true}`. While another Active or Pending member's current verified advert lacks bit 23 (`owner_recovery_v2`) it answers 409 `{"ok": false, "error": "waiting_for_receiver_upgrade", "capability": "owner_recovery_v2", "members": [...]}`; a member with no current advert does not hold it. The explicit seal's eviction of such a seat is roster-only too. |
| `POST /groups/:id/ban/:agent_id` (TreeKEM group, target with no seat and no leaf) | `200 OK` / `409 Conflict` | #1540: the ban is roster-only — no TreeKEM commit, no epoch change — and answers `{"ok": true, "revision", "roster_only": true}`. While another Active member's current verified advert lacks application bit 17 (`roster_only_ban_v1`) it answers 409 `{"ok": false, "error": "waiting_for_receiver_upgrade", "capability": "roster_only_ban_v1", "members": [<agent hex>...]}` and changes nothing. |
| `DELETE /groups/:id/members/:agent_id`, `POST /groups/:id/ban/:agent_id`, `POST /groups/:id/state/seal` (TreeKEM group) | `500 Internal Server Error` | #2135: `{"ok": false, "error": "treekem_rollback_failed", "detail"}`. The TreeKEM commit was made, the seal was refused, and the tree could not be restored. The daemon unloads the group's tree before it answers, so later TreeKEM operations on the group answer 424 "TreeKEM group not loaded" until the durable tree, which never held the commit, is reloaded (a daemon restart or the next rebind). This reply and an error log are the only places that name the failure. |
| Group sends, invites, member adds, seals, `POST /groups/:id/secure/encrypt` | `409 Conflict` | `{"ok": false, "error": "waiting_for_eligible_admin_revocation", "reason": ..., "state", "revoked_admins", "exit": "owner_recovery" \| "group_admin_revoked", "group_id"}`. No eligible admin remains, so no new message, admission or key can reach a revoked admin key. |
| Same routes | `410 Gone` | `{"ok": false, "error": "group_admin_revoked", "reason": ..., "state", "revoked_admins", "exit", "recreate_offer", "group_id"}`. A group without `OwnerCertified` admission whose admins are all revoked. This is final for the group. |
| `POST /groups/:id/secure/encrypt` (GSS plane) | `424 Failed Dependency` | `{"ok": false, "error": "no shared secret available — await welcome or ask admin to re-share"}`. The caller is an active member that holds no group secret and no verified-removal hold: an encrypted-group joiner still waiting for its welcome share. The keyless survivor of the 409 row below is not this state — its hold is what separates the two answers.
| `POST /groups/:id/secure/encrypt` | `409 Conflict` | `{"ok": false, "error": "a verified removal waits for its new group secret; ciphertext is withheld"}`. The local node verified a GSS removal or exclusion, but it holds no secret of the rotated epoch: it still waits for its sealed share (#1508), or it installed the exclusion keyless (#1578, below). The hold lasts until the seat is keyed again — a sealed share of the held epoch (or a later one) installs, or the key republication of #1663 seats the seat's KEM key again while the node holds no secret. It has no timer of its own. Between that republication and the share install the endpoint answers the no-secret `424` of the row above: the node still holds no secret to encrypt under. |

The same hold refuses group ciphertext on the paths that make no HTTP
response of their own, and each refusal carries the same reason text: a
group-scoped task-list seal fails the delta with
`CrdtError::Gossip("task seal: …")`; a group-scoped KV-store write
refuses with `KvError::SecureRecord` before any record is made; the
startup self-leave rekey defers its pass and logs the hold's reason.
The 202 queue paths above, invites and member adds make no group
ciphertext, so they refuse nothing here.

**The keyless survivor state (#1578).** A keyless GSS survivor is a member
of an encrypted group (`policy.confidentiality` `mls_encrypted`) whose own
roster seat carries no ML-KEM-768 public key; such a seat cannot receive the
re-sealed share of a rotated secret, so the member installs a verified
exclusion frame without the new secret. A `signed_public` group holds no
secret and no seat KEM key by design — its members are not keyless
survivors. While the state lasts: the node withholds new group ciphertext
with the 409 above; its catch-up answers omit `responder_state_hash` and
`responder_state_revision` (a
node that holds no secret of an epoch cannot vouch for a head of that
epoch; every other responder — a `signed_public` member, an
`mls_encrypted` joiner still waiting for its welcome share, and a
superseded intermediate head included — serves the field exactly as
before); and the author's removal obligation stays open — a keyless
install never proves delivery. The state ends when the seat is keyed
again. One exit: the seat leaves and re-joins with a verified KEM
binding — and a holder then seals the current secret to it and the
sealed share installs; the S4 delivery's own re-seal (its author resends
each round until the seat can take the share) or the next rotation do
this on their own, and `POST /groups/:id/secure/reseal` only builds the
envelope, which must still be delivered and installed. The second exit
is the key republication of #1663 (David's 28 Oct 02:25 GMT ruling):
the member signs its live ML-KEM-768 public key — the key its daemon
can open sealed shares under — in the domain
`x0x.member-key-republish.v1` and sends the typed `X0XKR1` frame to
its group peers; each peer that verifies the signature, the signer's
Active seat, the encrypted GSS plane and the frame's per-seat position
(`state_revision`, `key_sequence`) seats the key on the member's row
(replays, stale keys, frames signed before the seat's current
admission, and unsigned or wrong-signer frames are refused; see the
`X0XKR1` entry below). The republication is automatic: the keyless install
itself sends it, and a node that boots into the keyless state — or into the
keyed state whose share never installed — sends it at startup. A send the
carrier does not accept is not done: a recipient whose verified advert is
missing or expired, or whose send failed, keeps the frame owed, and the
daemon retries it until the advert sets the bit or rules the frame out. A
send the carrier accepts is not proof that the peer seated the key, so the
daemon sends the frame again to each owed Active recipient, up to 6
carrier-accepted sends. The sweep interval starts at 5 s and doubles to a
maximum of 80 s. A newer republication for the same group resets the count.
A recipient that leaves the group's Active roster, or is revoked, is no
longer owed. The receiver refuses a repeat of a seated key as `stale_key`,
so a repeat does no harm. The startup pass keeps the seat selected until the
share installs, so a restart sends it again. Once the seat is keyed — on the
survivor's own copy and on the authors' copies — the next S4 delivery round
seals the current secret to it and the share installs through the existing
path, which ends the hold and returns the served head. Share completion
stays distinct from that head: a catch-up answer from a seat an author's
roster leaves keyless is not share-possession evidence (such a seat cannot
hold the epoch secret), and the frame's ingest owes the republisher its
sealed share on the author's open S4 rows. That debt — not the roster key —
holds the row open whatever a restored head already reported: it ends only
when the carrier accepts a sealed share for the member, and a share batch
whose bounded retries fail leaves the obligation in place, re-sealed each
delivery round. If the member republishes while the author's GSS delivery is
open, the author resets the member's earlier convergence: the member
converges again only after the new-key share is accepted and the member
reports its head. A peer whose verified advert lacks `key_republish_v1` (bit
12) keeps the pre-#1663 behavior, so the seat stays keyless in that peer's
view until it upgrades or the member re-joins. The window between the keyed
seat and the installed share is the same superseded-intermediate shape the
02:09 ruling keeps as main's answer, bounded by the share delivery the S4
row owes. Until one of the two keys the seat again, the hold lasts until one
of these ends it:
- An installed share of the held epoch, or of a later epoch that a head
  commit pins. A sealed share that raised the local epoch past what the
  head commits completed no verified transition (#1775).
- A recorded actor of the hold sealing a later epoch's unpinned secret.
- The #1663 republication, while the node holds no secret.
- The exclusion installing with its own key. This ends every older hold.

A share of the held epoch ends the hold only when its sender is a
recorded actor of that hold, and the share's secret is the one recorded
for that sender (#1766). A share of the same epoch from a different
admin installs, but the hold stays. While a verified transition of
that epoch waits, a share of that epoch from any admin other than the
installed secret's sender replaces a secret that no commit pins. The
same rule applies to an unpinned secret of a later epoch: the early
sealed share raised the local epoch past the head, and a share of the
earlier epoch from any other admin displaces it. The waiting actor's
own share is one such share, so the frame it waits for installs
(#1775). The replace is not limited to the waiting actor. It fails
closed: the hold stays until the actor's own share installs, so a
third admin's replace can stall the group or lose a later key, but it
releases no ciphertext. A hold or a parked removal replaces only for a share epoch
above the epoch that the head commits. A keyless commit's epoch is the
one exception, under its mark's own rule (below). A displaced later secret is not lost: it parks in the
hold file with its sender and the displacing wait's epoch, and it
re-delivers through the ordinary share path once a head commits that
epoch — so the later rotation's own commit lands with its key, and an
honest share-before-commit reordering stalls on no re-delivery. A
promoted or superseded intermediate install parks the later key it
drops only when the held step that raises to that epoch has the key's
sender as its author. It drops any other later key. One exception:
when the hold file records no sender for the displaced secret, that secret parks nowhere and is lost. A crash
between the key write and its record write leaves the sender unknown,
with no provenance to re-deliver, and the daemon logs a warning. The
re-delivery also runs after an accepted share installs: a keyless
commit can commit the displacing wait's epoch with no share of its
own, so no later commit would carry it. The parked record goes when
its epoch commits, when a secret of its epoch or a later one is
already in, when its sender is revoked or the roster holds below
Admin, or when a held removal or ban targets its sender. A replay of
the installed frame also re-delivers it. The file keeps one parked record per group, and a live record
keeps the slot, so a second displacement in the same window parks
nowhere and is lost, with the same warning.

The hold file is local state, not an API. It stores the parked secret
in the clear, with its sender and epochs, written 0600 from creation.
A file that carries a keyless mark or a parked secret is version 2;
every other file is version 1. A binary that knows only version 1 does
not load a version 2 file: it keeps the file and holds that group.

After a #1578 keyless install, the head already commits the epoch, but
it binds the epoch, not the secret value (#1775). The durable keyless
mark keeps that epoch's first installed secret replaceable, and the
group's new ciphertext held, until the exclusion's own actor seals a
share of it. This also holds past the #1663 republication. Until then,
any secret whose sender the record does not name stays replaceable.
The mark claims exactly its own epoch, and the head that its keyless
commit moved, or a commit chained on that head. A sibling commit of the
epoch ends the mark. So does a head that commits a later epoch. A share
of a later unpinned epoch is not the mark's actor key. When the retained
log cannot prove the mark's head, the mark still holds its group, but
only its own actor's share may replace — the one share that settles it.

A known-empty evicted-removal hold ends at a secret of its epoch or a later
one, committed or not. A hold whose actor list is unknown (a pre-#1771
exclusion file) is ended by no secret that a commit does not pin.
One that carries removed members is an evicted removal's containment.

**Wire and capabilities.** The daemon advertises four more ADR 0093
application bits: `eviction_handoff_v1` (bit 4), `crypto_exclusion_v1`
(bit 5), `owner_recovery_v1` (bit 7) and `key_republish_v1` (bit 12,
the #1663 republication). The new frames ride the direct-message
carrier only. They are not on the metadata topic and not in a
legacy-decoded container:

- `X0XEVH1` — `EvictionHandoffV1`, signed evidence from one admin to the
  others. It carries no key material.
- `X0XCE1` — `CryptoExclusionV1`. It removes the retained TreeKEM leaf of
  a member that is already `Removed`. The roster does not change; the
  revision and the epoch advance together. The body is signed in domain
  `x0x.crypto-exclusion.v1`. A daemon sends it only to a member whose
  current verified advert sets bit 5, and it checks the recipient's agent,
  machine and binding revocations just before each send. A capable member
  that asks for TreeKEM catch-up gets held frames on this same carrier.

- `X0XKR1` — `MemberKeyRepublishV1` (#1663, bit 12 `key_republish_v1`).
  An Active member of an encrypted GSS group republishes its ML-KEM-768
  public key on its own seat — the recovery of the keyless survivor state
  above, without a leave and re-join. The frame is a
  `SignedMemberKeyRepublishV1`: a `MemberKeyRepublishBodyV1` and an
  ML-DSA-65 signature over it in domain `x0x.member-key-republish.v1`. The
  body fields, in postcard order, are:
  - `stable_group_id` — the group's stable ID.
  - `actor` — the republishing member's raw agent ID. The key seats on
    this member's own row only.
  - `agent_public_key_b64` — the actor's ML-DSA-65 agent public key
    (base64). It verifies the signature and must derive `actor`.
  - `kem_public_key_b64` — the ML-KEM-768 public key (base64) to seat.
    It must parse as an ML-KEM-768 public key; a correct length alone
    is not sufficient.
  - `state_revision` — the group state revision (the signed state-commit
    chain) that the actor held when it signed. This is the admission
    binding (David's 2 Nov 2026 ruling).
  - `key_sequence` — the republication counter within the admission. `0`
    is refused.

  It rides the direct-message carrier only. A daemon sends it only to a
  member whose current verified advert sets bit 12. Receivers verify the
  signature, the signer's Active seat, the encrypted GSS plane and the
  frame's position. Each seat has a local position
  `(kem_key_revision, kem_key_sequence)` (absent parts read as `0`). The
  frame's `(state_revision, key_sequence)` must order strictly after it,
  compared first by revision; if it does not, the frame is refused as
  `stale_key`. A seated frame moves the position to its own.

  **Re-admission.** A row that becomes Active from absent, `Removed` or
  `Banned` (by an add, an unban, or a catch-up apply) is a re-admission.
  The receiver clears the counter and sets the floor `kem_key_revision` to
  the state revision it held at that time. The removal commit advanced the
  chain, so a frame that the actor signed in an earlier admission carries
  a lower revision. If any peer relays that old frame, receivers refuse
  it as `stale_key`. Limits that remain:
  - A receiver that first learns the seat from a catch-up snapshot, with
    no earlier local row, uses its own revision before the apply as the
    floor. It can not tell an older admission apart from the current one
    for frames signed at or after that floor. A relay is then possible
    only for a frame signed at a revision at or above that floor.
  - If the actor's own state revision is lower than a receiver's floor,
    that receiver refuses the actor's frame as `stale_key`. The actor must
    republish at a later revision.
  - The actor can sign any revision. The binding stops relays of the
    actor's old frames; it does not defend against the actor itself.

  Typed refusals (`MemberKeyRepublishRefusal`):
  - `wrong_prefix` — the payload is not an `X0XKR1` payload.
  - `malformed` — the body does not decode, is not consumed exactly, has
    `key_sequence` `0`, or its KEM key is not an ML-KEM-768 public key.
  - `bad_signature` — the signature does not verify, or the embedded agent
    public key does not derive `actor`.
  - `group_mismatch` — the group ID is not this group's ID.
  - `group_contained` — the group is withdrawn or holds a fork-quarantine
    marker.
  - `actor_ineligible` — the signer is not an Active member on the named
    seat. An absent row and the join's key-only marker row (Pending) are
    not seated.
  - `crypto_plane_unsupported` — the group is not a GSS `MlsEncrypted`
    group.
  - `stale_key` — the position does not order after the seat's position:
    a replay, a stale key, or a frame signed before the seat's current
    admission.

  Two receiver outcomes are local and are not refusals: the group is not
  known on this node (nothing to seat), or the frame is sound but a local
  fault stopped the save.

- `X0XORC1` — owner recovery (ADR 0110 §4b(1), bit 7
  `owner_recovery_v1`). One postcard frame type with two variants: the
  owner's `OwnerRecoveryMandateV1` (signed by user key U in domain
  `x0x.owner-recovery.v1`) and the promoted member's `OwnerRecoveryV1`
  commit (agent signature in domain `x0x.owner-recovery.commit.v1` over the
  body, which embeds the mandate). The commit removes each revoked admin's
  seat (with its TreeKEM leaf, with one GSS rotation, or the roster seat
  alone in a `SignedPublic` group) and makes the promoted member Admin.
  Receivers accept it only under the §4b(1) rule. Typed refusals:
  `recovery_not_needed`, `waiting_for_active_admin` (no Active admin
  seat), `recovery_head_mismatch`,
  `recovery_signer_not_owner`, `recovery_member_ineligible`,
  `recovery_proof_invalid`, `recovery_group_quarantined`. The promoted
  member holds the commit while a known Active member's current advert
  lacks bit 7 (D76).

- `X0XORC2` — owner recovery V2 (#2139, bit 23 `owner_recovery_v2`). The
  same postcard frame type; only its third variant, `CommitV2`, travels
  under this prefix, and `CommitV2` under `X0XORC1` (or another variant
  under `X0XORC2`) is `malformed`. The body is a complete V1 body plus the
  excluded seats and the author's exclusion anchor, signed in domain
  `x0x.owner-recovery.commit.v2`; its one TreeKEM commit removes the leafed
  revoked admins' and the excluded creator's leaves together, with the
  binding `treekem:epoch=<n>:commit=<blake3>`. The receiver checks the
  removed leaves as a set against those seats' leaves on its own tree. The
  same typed refusals apply, plus `recovery_exclusion_unproven`: the anchor
  is more than 300 s ahead of the receiver's clock, or the receiver lacks an
  excluded seat's certificate bytes (it asks for them); the frame is kept
  and retried, not refused. A 0.49.x node does not route this prefix to
  owner recovery and applies nothing; an author downgraded to 0.49.x can
  resend a saved V2 frame to bit-7 members.

DM history does not record these frames: they are protocol traffic. A user
message that only starts with the same letters stays history.

### Ownerless attestation and re-seat (ADR 0109, S3)

A node can hold a stale base or a fork with no exit. S3 gives each case a
typed exit. An admin signs an attestation for one node only (D41). Nothing
here marks, evicts or clears another member.

**`GET /groups/:id` → `recovery`.** The object is `null` when this node
holds no S3 state for the group. Otherwise `state` is one of these, with
the fields shown:

| `state` | Fields | Meaning |
|---|---|---|
| `catching_up` | `attested_by`, `verified`, `cursor`, `segment_terminal` | An admin's attestation (ATA) covers this node's gap. The node applies the attested links. While a verified catch-up makes progress, a soft refusal (for example `rate_limited`) or a silent round does not change the state. A new verified attestation counts as progress for the hold only; it does not defer `renewal_due`. After 10 minutes without progress, the next refusal or silent round replaces it with `awaiting_attestation`; that timeout alone does not change the state. At its segment terminal the state clears only when the node holds its keys (on TreeKEM, its TreeKEM group; on GSS, an Active seat). A node there without keys keeps `catching_up` for at most the Welcome's 10-minute lifetime, then shows `readmission_required`. An armed attestation with no progress asks for renewal (`renewal_due`) after 30 minutes. A hard refusal, for example `not_a_member`, replaces it at once. |
| `awaiting_attestation` | `reason`, `asked`, `next_retry_at_ms` | The node asks capable admins, then members. `reason` is `no_capable_peer`, `no_reply`, `segment_exhausted`, `renewal_due`, `provisional_unverified`, `admins_answered` (a joiner whose seal was not served: every capable admin on its roster answered for this join attempt, none attested, and the node asks no one again until an admin attests or a new attempt begins), or the last refusal reason. |
| `readmission_required` | `cause`, `asked`, `exit` | `cause` is `base_beyond_retention` or `local_state_lost`. `exit` is `manual_remove_and_reinvite` until ADR 0114's repair is in effect. A readmitted joiner whose own admission commit (`MemberAdded` or `JoinRequestApproved` with a Welcome reference) cannot fetch its staged Welcome (the admitting admin restarted, or the Welcome's 10-minute lifetime passed) comes back to this state and stops asking. Its join attempt ends with `last_join_outcome` `timed_out`, reason `rearm_original_result_unavailable` (ADR 0107), and it applies no later attestation for that attempt. The same end comes to a node without keys whose catch-up reached its segment terminal, or that waits with no live recovery reference, when no Welcome arrives within those 10 minutes; it shows `base_beyond_retention` whether or not it was readmitted. A node that holds its keys never ends this way. A node without keys keeps this state, and any other final state on this table except `manual_clear_required`, until it has keys or a new verified invite starts a new attempt. `manual_clear_required` is dropped once its reference is gone, because there is then nothing to clear. |
| `manual_clear_required` | `ref` | The head is on the admin's chain, but the marker names a sibling. Use `POST /groups/:id/quarantine/clear`. |
| `reseat_required` | `cause`, `ref`, `last_refusal`, `asked` | `cause` is `not_on_chain`, `attestation_conflict`, `not_a_member` or `reseat_failed`. An admin must re-seat this node by hand. When this node refuses a re-seat authorisation, `last_refusal` is `authorisation_refused:<cause>`, where `<cause>` is `signature`, `signer`, `subject`, `basis`, `base_seats_subject` or `expired` (ADR 0109 §3); other failed checks, for example `group_mismatch` or `reseat_invite_unpaired`, show their own name. When the join route refuses the staged join with 409, `last_refusal` is that refusal's reason, for example `owner_mismatch` or `invite_downgraded` (another status shows `join_<status>`). Each re-seat invite refusal is also counted in `invites_refused {reason}`. |
| `reseat_in_progress` | `authorised_by`, `phase`, `expires_at_ms` | A valid authorisation arrived. The staged join runs. |
| `recovery_deferred` | `cause`, and `file` for a damaged sidecar | `home_gate_closed` (Home activation is off) or `host_commit_pending`. Inside an uncommitted ADR 0094 upgrade trial S3 creates no sidecar and writes no placeholder, and a damaged sidecar stays in place; after host commit S3 continues (a damaged file is then quarantined and rebuilt). |
| `recovery_refused` | `reason` | `banned_or_revoked`. Final. |
| `sidecar_unavailable`, `sidecar_newer_format`, `sidecar_quarantine_failed` | `file` and `cause`, `version` or `step` | ADR 0108 §5a. S3 makes no transition for the group. |

**A forked head behind an armed gap record (#871).** A joiner whose
served chain crossed a gap under an owner's or an admin's terminal
attestation keeps a durable gap record (`invite_lineage.anchored_gap_refusal`).
While it is armed, a catch-up page applies only when it links from the
current head and matches the attested sequence. A head on a fork can never
link, so every page is refused. The gate does not expire, and there is no
local clear for it: an expiry would let unattested pages apply, and
overwriting the revision or the hash would break the next attested commit.
With no progress the node asks capable admins for an attestation: after
10 minutes (`GATE_STALL`) for a gap armed by an owner's attestation, and
after 30 minutes (`ATA_ARMED_LIFETIME`) for a gap armed by an admin's
attestation. An admin that finds the head on no chain of its
own answers `not_on_chain`, and the node shows
`reseat_required {cause: not_on_chain, ref: {"kind": "gap", ...}}`. The
exit is an admin's manual re-seat with that `gap` ref (or the removal) as
its basis. The swap replaces the whole group record and retires the gap
record; the refusal stays in the sidecar as a retired record. A node that
cannot reach a capable admin keeps the gate and shows
`awaiting_attestation`.

After an ADR 0108 §5a rebuild the object also has
`recovery_sidecar_rebuilt: {file, txid, lost}`. A `ref` is
`{"kind": "marker", "revision", "state_hash", "committed_by", "observed_at_ms", "no_anchor"}`
or `{"kind": "gap", "reason", "head_state_hash", "terminal_revision", "terminal_state_hash"}`.

**`POST /groups/:id/members/:agent_id/reseat`.** Admin only. Body:

```json
{"reason": "forked while partitioned",
 "basis": {"kind": "removal", "revision": 7, "state_hash": "<hex>"}}
```

`basis` is a `Removal` (the subject's removal commit on this admin's own
chain) or a `ref` object from a request this admin answered with
`not_on_chain`, or that the subject reported as `attestation_conflict`. The
route checks in this order and refuses with the first failure:

| Status | `reason` | Check |
|---|---|---|
| 400 | `reason_required` | `reason` is empty. |
| 400 | `basis_unknown` | `basis` does not parse. |
| 403 | (session token) | A Home or OwnerCertified group, and the caller uses a session token, not the durable API token. A re-seat credential of an owner-axis group admits a device, so a session bearer never mints one. The error text is the Home mutation fence's. |
| 503 | `recovery_deferred` | `detail.cause` is `host_commit_pending`: an ADR 0094 upgrade trial is not yet host-committed and the group has no sidecar. The route signs, stores and mints nothing. |
| 409 | `admin_contained` | This admin's own record has a marker or an armed gap. |
| 409 | `subject_active` | The subject is Active. Remove it first with `DELETE /groups/:id/members/:agent_id`. |
| 409 | `subject_banned_or_revoked` | The subject is banned or its agent is revoked. |
| 409 | `basis_unknown` | The basis is not a removal of the subject on this chain, and not a known `ref`. |
| 409 | `reseat_removal_not_own` | Owner-axis group, this admin does not hold the owner's USER key, and the `Removal` basis is not this admin's own removal (§3a, D170). |
| 409 | `reseat_receiver_upgrade_required` | Same promoted-admin path: `detail.members` names each Active member without a current verified `group_reseat_mandate_v1` advert (the capability floor). |
| 409 | `subject_certificate_unavailable`, `subject_certificate_invalid` | Same path: this admin does not hold the subject's owner certificate, or it does not verify against the owner. |

After the checks the route writes durable state. These 503 refusals come
from storage or invite encoding, not from the request. Try the call again:

| Status | `reason` | Cause |
|---|---|---|
| 503 | `not_durable` | The roster write that revokes the replaced re-seat invite (owner path), or that records the new re-seat invite (promoted-admin path), is not durable. |
| 503 | `invite_sign_failed` | Promoted-admin path: the re-seat invite does not sign (for example, the group name is longer than the invite limit). |
| 503 | `invite_too_large` | Promoted-admin path: the encoded re-seat invite link is longer than the invite link limit. |
| 503 | — (`error`: `the re-seat authorisation is not durable`) | The sidecar write that stores the new authorisation is not durable. This body has no `reason` field. |

On the owner path the invite is minted by the ordinary invite
transaction, so its refusals have the same form as `POST /groups/:id/invite`.
On the promoted-admin path the three 503 refusals above leave the
previous authorisation and its invite unchanged: the replaced invite is
revoked in the same roster write that records the new one. On the owner
path the replaced invite is revoked first, durably, so a later 503 leaves
the subject with no consumable re-seat invite; call the route again. The
route never revokes the replaced invite after it stores the new
authorisation: if that revocation then failed, the old invite would stay
consumable with no paired authorisation.

On success (200) the route mints an invite addressed to the subject and
signs a `ReseatAuthorisation` (domain `x0x.reseat-authorisation.v1`). An
admin that holds the owner's USER key mints an ordinary owner-countersigned
InviteV4. A promoted admin mints a re-seat invite signed by its agent key
alone; at seal it embeds a `ReseatMandateV1` (domain
`x0x/owner-axis/reseat-mandate-admin/v1`) in the `MemberAdded` field
`reseat_mandate`, in place of the owner mandate. A receiver refuses a bad
one with `reseat_mandate_invalid` and one cause of `signature`,
`signer_not_admin`, `policy_mismatch`, `not_previously_seated`,
`removal_mismatch`, `certificate_invalid`, `role_raised` or
`binding_mismatch`, and keeps its state unchanged. The
answer is `{"ok": true, "group_id", "subject", "basis", "authorisation": {"signer", "expires_at_ms", "digest"}}`.
The admin keeps the authorisation in its sidecar and sends it to the
subject. A second call for the same subject replaces the authorisation and
first revokes the replaced one's unconsumed invite. At seal, a re-seat
invite whose authorisation has expired seals nothing
(`reseat_invite_unpaired`). The subject needs no operator step (D79). It journals, joins
with the invite, and swaps the new record in when it is Active with
keys. On failure it restores its contained record and shows
`reseat_required` with `cause: reseat_failed`.

**`GET /groups/:id/recovery`.** Answers `{"group_id", "recovery", "requesters", "issued_reseats", "retired_records", "sidecar": {"file", "rebuilt_from"}}`.
`requesters` and `issued_reseats` are filled only while this daemon holds
an Active admin seat. `issued_reseats_lost` is `true` on an admin whose
sidecar was rebuilt (§4): its unconsumed authorisations are gone, so it
calls the route again. `sidecar.copies` lists each quarantined copy with
`file`, `txid`, `state` (`pending` or `history`) and `size`; S3 never
deletes them. Each requester row has `requester`, `head_revision`,
`head_state_hash`, `refs`, `answer` and `at_ms`. The list keeps 32 rows per
group for 24 hours.

**Join carry.** `JoinResultMessage::Result` has an optional
`admin_attestation` key. The authority adds it only for a joiner whose
current verified advert sets `group_terminal_attest_v1`, and only when no
owner v2 attestation is served. The joiner verifies it, applies the
attested links state-only, then applies its own `MemberAdded`. A join poll
that ends on an attempt S3 holds keeps the stub, and `join-status`
reports the `recovery` state (`catching_up`, `awaiting_attestation`, …) in
`last_join_outcome.outcome` with reason `adr0109_recovery_held`, never a
bare `timed_out`.

**Home.** Home activation is off (§4, D81). For a Home-policy group S3
issues, requests and arms no ATA, and the node shows `recovery_deferred`
with `cause: home_gate_closed`. The manual re-seat still works.

**Wire and capabilities.** The daemon advertises
`group_terminal_attest_v1` (bit 8) and `group_reseat_mandate_v1` (bit 9). `group_attest_request` and
`group_attest_response` ride the direct-message carrier on the typed prefix
`X0XGRC1` with an exact-consumed postcard body. A response answers
`attested`, `on_chain`, `not_on_chain`, `reseat` or `refused` with one of
`attester_quarantined`, `attester_behind`, `not_an_admin`, `not_a_member`,
`banned_or_revoked`, `base_beyond_retention`, `rate_limited`. The ATA is
signed in domain `x0x.admin-terminal-attest.v1\0`. DM history does not
record these frames.

**Sidecar.** S3 state lives in `<data_dir>/group-recovery/<stable_group_id>.grecov`
(header `X0GRCV1\0`, postcard body). `named_groups.json` and
`home-suite-groups.json` do not change format. The body holds the ADR 0109 §4
fields (`generation`, `rebuilt_from`, `served_chain`, `active_ata`,
`queued_terminal`, `authoritative_record`, `reseat_journal`,
`staging_record`, `issued_reseats`, `retired`) and, after them, two more:

- `attestation_conflict`: a verified ATA whose sequence diverges from
  `active_ata` (§2 "Conflict"). While it is kept, catch-up stops at the
  common prefix, no ATA arms, and the node shows
  `reseat_required {attestation_conflict}`. A re-seat swap clears it.
- `authoritative_binding`: the exact `before` and `after` heads (state
  revision, state hash, marker identity) of the transition that wrote
  `authoritative_record`, and the earlier authoritative record when the
  legacy view already held a placeholder (§4 "Transactions"). Load
  reconciliation uses it to choose which record replaces the legacy
  placeholder (§4 "Crash reconciliation at load").

The ADR 0085 rule 6 fixture is `tests/fixtures/group_recovery_v1.bin`
(provenance beside it), with every field set.

### Certificate rebind (ADR 0110 §4a)

In an `OwnerCertified` group, a renewed certificate keeps a member's seat
only through a `CertificateRebindV1` commit. The commit changes only that
seat's committed certificate and digest. Role, membership, TreeKEM leaf and
epoch do not change. An announced renewal alone does not keep a seat.

`POST /groups/:id/members/:agent_id/certificate/rebind` is the agent's
self-rebind. `:agent_id` must be this daemon's own agent. Body (optional):

```json
{"certificate": "<base64 storage encoding, the certificate.storage_b64 of POST /owner/agents/issue>"}
```

Without a body the daemon uses the agent certificate it uses now. The
**cutoff** is `not_after − τ` (τ = 300 s) of the seat's committed
certificate, on this daemon's clock.

| Case | Status | Body |
|---|---|---|
| Before the cutoff, every other Active member's current verified advert sets `certificate_rebind_v1` | `200 OK` | `{"ok": true, "group_id", "agent_id", "certificate_digest", "not_after", "state_revision", "state_hash"}` |
| After the cutoff | `409 Conflict` | `{"ok": false, "error": "rebind_window_closed", "state": "waiting_for_admin_rebind", "designated_admin", "renewal_digest", "handed_to": [...]}`. The daemon sends the renewal to every eligible admin in an `EvictionHandoffV1`. At expiry the designated admin commits the rebind instead of the removal. |
| Another Active member's advert does not set `certificate_rebind_v1` (lacking or unknown) | `409 Conflict` | `{"ok": false, "error": "waiting_for_receiver_upgrade", "named": [...]}`. Rebinding is off; at expiry the seat is evicted. |
| This replica's head is not synced (§2): no completed catch-up round for the current head, or unresolved higher-head evidence | `409 Conflict` | `{"ok": false, "error": "waiting_for_head_sync", "state": "waiting_for_head_sync", "detail"}`. Nothing is sealed. The daemon holds the rebind and runs a head catch-up round; it checks the rules above again and commits the rebind when the head is synced. `GET /groups/:id` lists it in `held_self_rebinds` with cause `waiting_for_head_sync`. |
| Every other admin's certificate is expired (§4b(2)) and this agent is an admin | as above | The self-rebind runs after the cutoff too. A known Active member whose current advert lacks the bit holds it: `409` with `waiting_for_receiver_upgrade` and `named`; the held rebind commits when the hold lifts. Unknown or offline members do not hold it. |
| `:agent_id` is another agent, or this agent is revoked | `403 Forbidden` | `{"error": "rebind_signer_ineligible"}` |
| The seat is not Active | `409 Conflict` | `{"error": "rebind_seat_not_active"}` |
| The renewal does not verify against the group owner for this agent, is expired, or the group has no owner | `422` | `{"error": "rebind_certificate_invalid"}` |
| The renewal's `not_after` is not later than the committed one | `422` | `{"error": "rebind_not_later"}` |
| The `certificate` field is not a base64 storage-encoded `AgentCertificate`, or there is no body and no loaded agent certificate | `400 Bad Request` | `{"error": "rebind_certificate_invalid", "detail"}` |
| The encoded rebind frame is larger than the frame limit | `413 Payload Too Large` | `{"error": "rebind_frame_oversized", "group_id"}`. Nothing is committed. |

Receivers refuse a frame with the same typed reasons, plus
`rebind_digest_mismatch` when the seat's committed digest is not the old
digest in the frame. Receivers do not enforce the cutoff.

**Effect on this daemon's own certificate (#1357).** When the renewal
passes the checks above (the `422` rows do not apply), the daemon also
starts to use it as its own agent certificate. This occurs whatever the
seat outcome is: `200`, `rebind_window_closed`, or a held rebind. It also
occurs when this daemon receives a committed rebind of its own seat. The
daemon adopts the renewal only if all of these are true:

- it binds this daemon's own agent;
- its owner signature verifies;
- the user that issued the certificate in use issued it;
- it is not expired;
- its `not_after` is strictly later than the `not_after` of the
  certificate in use. A certificate with no expiry counts as latest, so
  the daemon never downgrades.

The daemon writes the renewal atomically to `agent.cert`, so a restart
keeps it. Its later announcements carry the renewal. If you consented to
user-identity disclosure (`POST /announce` with both flags), the daemon
re-announces at once. If a check fails, the daemon keeps its certificate,
and the route response does not change.

This is necessary for an expiring certificate. Before this change, the
daemon used the certificate that it loaded at startup until a restart.
After that certificate expired, the daemon announced an expired binding.
Thus no peer's pinned send reached the daemon (ADR 0107/0115), and the
designated admin's post-cutoff rebind never arrived. There is no change
to the wire format, and there is no new route or field. The Engineer made
this decision on 24 Oct 2026, and it is pending ZCode's concurrence.

`GET /groups/:id` adds:

```json
"certificate_rebind": {
  "waiting_for_admin_rebind": [
    {
      "cause": "waiting_for_admin_rebind",
      "agent_id": "<64-hex agent id>",
      "designated_admin": "<64-hex agent id>",
      "old_certificate_digest": "<hex digest>",
      "renewal_digest": "<hex digest>",
      "since_unix_ms": 1788091300000
    }
  ],
  "held_self_rebinds": [
    {"cause": "waiting_for_receiver_upgrade", "agent_id": "<64-hex>", "named": ["<64-hex>"]}
  ],
  "held_renewals": ["<64-hex agent id>"]
}
```

`waiting_for_admin_rebind` ends when a rebind or a removal for the seat
lands. A `held_self_rebinds` entry has cause `waiting_for_receiver_upgrade`
while a §4b(2) hold names members, and `waiting_for_head_sync` with an
empty `named` while it waits only for the §2 head sync. `held_renewals` lists the seats for which this admin holds a
verified renewal from a hand-off. A verified rebind ends the seat's expiry
row with `termination_cause` `certificate_valid`. While every admin other
than the target is expired, the row shows `waiting_for_admin_certificate_renewal`
naming those admins, or `waiting_for_receiver_upgrade` while a §4b(2)
self-rebind is held.

**Wire.** `X0XCRB1` — `CertificateRebindV1`, signed in domain
`x0x.certificate-rebind.v1`, capability `certificate_rebind_v1` (bit 6). It
rides the direct-message carrier only, to members whose current verified
advert sets bit 6, with the same per-send revocation checks as
`CryptoExclusionV1`. It carries no key material. A capable member that asks
for TreeKEM catch-up gets held frames on this carrier.

### Roles

Admin is root for the group. A hostile or compromised Admin can admit members,
remove members, rekey secure material, change policy, assign roles, and delete
the group for everyone. Keep the admin set small, and do not map softer
application roles onto x0x Admin.

`x0x group set-role` accepts only:

- `admin` — full group control, including membership, policy, rekey, role
  assignment, and deleting the group.
- `member` — ordinary participant.

Stored legacy `owner` entries still render/read as admin-equivalent for old
groups, but `owner` is not assignable. `moderator` and `guest` remain reserved
and non-assignable.

### Leaving vs deleting a group

`x0x group leave` (`DELETE /groups/:id`) is self-removal: **I'm out; the
group lives on**. Any rank may leave, but the last admin receives `409` and must
promote another admin first (or delete instead). Local secure material is wiped
on leave. Exception (#369): when the leaver is the group's only remaining
member, the self-leave IS a deletion — it runs the same terminal withdrawal as
`x0x group delete` below (withdrawn tombstone, key wipe, `GroupDeleted`
propagation) and answers `{"ok":true,"deleted":"<name>"}` instead of
`{"ok":true,"left":...}` so clients can tell the two outcomes apart. Tombstone
visibility: `GET /groups` hides withdrawn records; `GET /groups/:id` serves
them with `"withdrawn": true`; `GET /groups/discover` deliberately still
emits withdrawn cards so stale public discovery listings are superseded.

**Forgetting a non-member Space locally (#2935):** when this daemon holds a
non-withdrawn Space record where its local agent is not an active member
(absent from the roster, `Removed`, `Banned`, or `Pending` with a known role),
`DELETE /groups/:id` with the **durable API token** forgets the Space locally
without publishing or sending anything to the group and answers
`{"ok":true,"left":"<name>","local_only":true,"forgotten":true}` (adding
`"pending_request_open":true` if a local join request/attempt/open join was
still open and `"cleanup_incomplete":[...]` if a post-commit durability or
sidecar/snapshot cleanup step did not finish). Session tokens continue to
receive `403` (`reason: "durable_token_required"`). Refusals fail closed:
unknown seat/role state or a lost S3 placeholder returns `403`
(`seat_state_unknown`), an active sibling alias returns `403`
(`active_seat_under_alias`), a withdrawn sibling returns `409`, an open re-seat
journal returns `409` (`reseat_in_progress`), an unreadable recovery sidecar
returns `409` (`recovery_state_unreadable`), and unrestored sidecars or a
failed swap/held-back group return `503`. As with ordinary leave, live KV store
handles are retired while on-disk KV store and task-list files stay on disk
(use `x0x store delete` and `x0x tasks delete` to purge them). Forgetting a
banned Space removes only the local copy and does not lift the ban at the group
authority.

`x0x group delete` (`POST /groups/:id/state/withdraw`) is admin-only and
irreversible: **group over for everyone, permanently**. It seals the unchanged
signed terminal `GroupDeleted` commit over metadata/direct delivery; the
withdrawn public card supersedes discovery. After delete, each recipient keeps
only a withdrawn keyless tombstone/terminality marker: MLS/TreeKEM/GSS key
material is wiped, the tombstone's commit log is compacted to the final signed
withdrawal commit, all authoring is rejected, and the tombstone expires from
memory and disk after the 48-hour withdrawal retention window (matching the
48-hour withdrawn-card announcement window, after which all pre-deletion 24 h
cards have expired). Delivery is best-effort to online/reachable peers;
offline peers are not guaranteed to receive the delete event.

### Phase C.2 — distributed shard discovery

x0x indexes `PublicDirectory` groups across **tag / name / exact-id
shards** over PlumTree gossip. No DHT, no special node roles.

Topic format: `x0x.directory.{tag|name|id}.{shard}` where
`shard = BLAKE3(domain || lowercase(key)) % 65536`.

- A group's tags fan out to tag shards (one per tag).
- The group name fans out to name shards (one per whitespace-delimited word).
- The `group_id` fans out to exactly one id shard.

Peers subscribe to shards of interest via
`POST /groups/discover/subscribe {"kind":"tag","key":"ai"}`. Subscriptions
persist to `~/.x0x/directory-subscriptions.json` and are restored on
restart with random jitter (0–30s) to avoid anti-entropy storms.

Messages on shard topics are `DirectoryMessage::{Card, Digest, Pull}`:
- `Card` — signed `GroupCard` (data plane). Receivers verify the
  authority signature before caching; unsigned or bad-sig cards are
  dropped. A defensive check drops any non-PublicDirectory card that
  leaks onto a public shard.
- `Digest` — periodic AE summary of known entries
  `(group_id, revision, state_hash, expires_at)`.
- `Pull` — peer asks the authority to re-broadcast specific group_ids
  it's missing or has at a stale revision.

**Privacy contract (hard guarantees):**
- `Hidden` — never published to any topic.
- `ListedToContacts` — never published to public shards; delivered
  pairwise to Trusted/Known contacts via direct-message framing
  (`X0X-LTC-CARD-V1\n<card-json>`).
- `PublicDirectory` — published to tag + name + id shards.

### Phase E — public-group messaging

**Send request — ADR-0040 fields.** `POST /groups/:id/send` accepts two
optional attribution fields alongside `body` / `kind` / `thread_root` /
`thread_parent`:

| Field | Type | Validation | Meaning |
|---|---|---|---|
| `mentions` | array of string | each exactly 64 lowercase hex (an AgentId); structural check at ingest — malformed items fail decode and the message is dropped by receivers | Structured mentions. A receiver whose local AgentId is in the list gets a WS `mention` event. Mentions are never inferred from message text. |
| `delegation_digest` | string? | exactly 64 lowercase hex (BLAKE3 of the authorizing delegation); owner-daemon-only on send | The message author acts under a `send_as` grant: the author signs with its OWN key and cites the grant by digest. Receivers require a locally durably-committed delegation authorizing that author before caching/routing — unauthorized attribution is dropped. |

On the wire, both fields live inside the signed `GroupPublicMessage` (v3
signature domain when populated; byte-identical to earlier domains when both
are absent). A `kind: "delegation"` carrier must NOT also carry
`delegation_digest`. Both fields are CLI-reachable: `x0x group send`
takes `--mentions <hex>` (repeatable) and `--delegation-digest <hex>`;
grant *issuance* works via `x0x group delegate`.

`GET /groups/:id/messages` augments each returned `GroupPublicMessage` API view
with `msg_id`, `timestamp_utc` (the sender's claimed `timestamp` converted to
RFC 3339 UTC ms — not verified, not local receive time), and — when the message
is backed by durable history — local `seen_at_ms` and `seen_at_utc`. The signed
wire struct itself is unchanged.

### Delegation (ADR-0040)

`POST /groups/:id/delegate` issues a signed, bounded, expiring grant **inside
a space**. The delegator (A) signs the `Delegation` with A's own ML-DSA-65
key; the delegate (B) never holds A's secret. A later B message cites the
grant via `delegation_digest`; authority is re-derived from durable group
history on every use — a forged digest, expired grant, or depth>2 chain is
rejected before the message is cached or routed. There is deliberately no
owner-transfer verb on the wire (task-ownership transfer was descoped — see
the ADR README erratum).

Request body:

| Field | Type | Required | Notes |
|---|---|---|---|
| `to_agent` | string | yes | 64-hex AgentId of an active group member |
| `scope` | string | yes | `"task_execute"` or `"send_as"` |
| `verbs` | array of string? | no | omitted = all verbs in scope; each of `claim`, `complete`, `send_public_message`; must belong to the scope; non-empty |
| `expiry_ms` | u64 | yes | unix ms; must be strictly after issuance |
| `task` | string? | task_execute only | 64-hex TaskId; rejected for `send_as` |
| `parent` | string? | no | 64-hex parent delegation digest for depth-2 re-delegation; parent must be live, name the caller as delegate, and bound/attenuate the child |

Success `200`:

```json
{
  "ok": true,
  "effective": true,
  "effectiveness": "durable_group_history",
  "delegation_digest": "589cac…",
  "depth": 1,
  "expiry_ms": 1788093176000,
  "notification": "durable_ack",
  "msg_id": "db3c02…"
}
```

Effectiveness is exactly "the carrier message is durably committed in this
group's history" — never "the notification was received". `notification`
reports the best-effort DM handoff to the delegate and is informational
only: `"durable_ack"` (gossip-inbox path; the delegate's application ACK
arrived), `"raw_quic_acked"` (raw-QUIC path; the delegate's reader drained
the bytes, no application ACK), `"raw_quic"`, `"relayed"`, `"loopback"`, or
`"unreachable:<error>"`. The notification DM
payload is the ASCII prefix `x0x-delegation:v1:` followed by the signed
delegation JSON (arrays-of-bytes fields; no outer wrapper).

`GET /groups/:id/delegations` lists effective delegations re-derived from
durable history (survives restarts; fail-closed on incomplete history scans).
Each row: `delegation_digest`, `from_agent`, `to_agent`, `scope`, `verbs`,
`issued_at_ms`, `expiry_ms`, `depth`, `task_ref`.
The durable operator token retains its read. A session bearer needs **active
local membership** in the named group, even when its read policy is public;
a known group with no active local seat returns 403 with
`reason: "group_membership_required"` before any delegation fields are read
or returned. An unknown group returns 404. Rider tokens receive 403.

Verified behaviour (this campaign): delegate → B sends citing the digest →
message accepted and attributed (author = B); the same send with a forged
digest answers `409 send_as unauthorized: referenced delegation is not durably
committed in this group's history`.

For groups whose `confidentiality == SignedPublic` (the `public_open`
and `public_announce` presets), messages are signed ML-DSA-65 artefacts
on `x0x.groups.public.{group_id}`:

```rust
GroupPublicMessage {
    group_id, state_hash_at_send, revision_at_send,
    author_agent_id, author_public_key, author_user_id,
    kind: Chat | Announcement,
    body, timestamp, signature,
}
```

Write-access is enforced at both endpoint and ingest:

- `MembersOnly` — only active members may send.
- `ModeratedPublic` — any non-banned author may send (moderators
  remove inappropriate content later).
- `AdminOnly` — only active admins may send; legacy `Owner` entries count as
  Admin-equivalent.

Banned authors are rejected in **every** write-access mode. `POST
/groups/:id/send` also rejects `MlsEncrypted` groups (route to
`/secure/encrypt` instead). `GET /groups/:id/messages` returns the
cached history:

- `read_access == Public` — open to any caller with a valid API token.
- `read_access == MembersOnly` — requires active membership.
- `MlsEncrypted` — returns 400 (encrypted history belongs elsewhere).
- Withdrawn groups return 409 and do not restart public-message listeners.

#### Bootstrap outbox sidecar (ADR 0030 §5)

Adding a member to a SignedPublic group owes that member a roster snapshot.
Since v0.38.0 the delivery is a durable obligation rather than a
fire-and-forget send, so an offline recipient still receives it. Obligations
are persisted to **`<data_dir>/public_group_bootstrap_outbox.json`**, capped at
1024 entries, and retried with exponential backoff to 60 s until the recipient
returns a durable (v2) application ACK for that exact frontier.

Two operator-visible consequences:

- The sidecar is loaded **fail-closed** at startup. An unsupported version, an
  over-cap file, a duplicate key, or a payload contradicting the frontier it
  claims **aborts daemon startup** rather than silently dropping a promised
  delivery. If a daemon refuses to start citing this file, the file is the
  problem — inspect it rather than deleting it blindly, since each entry is a
  delivery someone is still waiting for.
- Deleting the sidecar discards outstanding obligations permanently. Affected
  members will not receive their snapshot until they are re-added.

#### Threading (ADR-0029)

`POST /groups/:id/send` accepts two optional threading fields:

```json
{
  "body": "text",
  "thread_root":   "<64-char lowercase hex msg_id>",
  "thread_parent": "<64-char lowercase hex msg_id>"
}
```

- `thread_root` — `msg_id` of the first message in the thread.
- `thread_parent` — `msg_id` of the direct parent reply target. Requires
  `thread_root` to also be set. A direct reply to the root sets both fields
  to the root's `msg_id` (NIP-10 semantics).
- Both fields must be exactly 64 lowercase hex characters; 400 is returned
  otherwise.

The response includes `"msg_id"` — the stable BLAKE3 identity of the message —
and `"fan_out"` — the eager-peer publish count at gossip `publish_local`
(issue #296). `fan_out` is always present. `0` means no remote eager peer
was offered the message (solo node, or every eligible peer cooled/excluded).
HTTP 200 is preserved when the local ledger/cache write succeeded; delivery
is a separate fact.

`"topic"` is the per-group public topic the message was published on.
`"fallback_topic"` is `"x0x.groups.public.v1"` when one copy also went to
that global topic, and `null` otherwise (#1964). The global copy is sent
only while the per-group topic is fresh: the daemon started less than
120 s ago, or an active member joined or changed less than 120 s ago.

```json
{ "ok": true, "msg_id": "<64-char hex>", "group_id": "...", "topic": "...", "fallback_topic": null, "timestamp": ..., "fan_out": 1 }
```

Every message item returned by `GET /groups/:id/messages` also includes
`"msg_id"`.

**Sender standing (#2475).** Group message rows delivered to agents and riders carry an additive `sender_standing` field: `same_owner` (this daemon or another agent of the local owner), `trusted` (a `Trusted` contact), `grant` (holds an active DM share grant from the local owner covering the reading rider, or the local daemon for owner reads), `allowed_human` (reserved for the per-human allow list, #2472; not emitted yet), or `stranger` (anyone else, including senders that are blocked, revoked, pin-mismatched, whose machine cannot be resolved, or whose author is not bound to a verified signature). The first matching level wins. After a daemon restart, until the sender's machine is confirmed again, a `Trusted` contact keeps `trusted` from the machine records saved with the contact, if none of those machines is revoked or pin-mismatched. Open-join groups, groups with `read_access = public`, and groups with `write_access = moderated_public` accept posts from strangers, and group membership never raises DM trust, so a harness can use this tag to filter or ignore stranger posts. The field appears on group-scope items of `GET /rider/inbox` and `GET /rider/events`, on items of `GET /groups/:id/messages`, and on group-scope rows of `GET /history`, `GET /history/message/:msg_id`, and `GET /history/search`. It is derived at read time and never stored or sent on the wire. The harness wake path ignores foreign group mentions from strangers by default.

The endpoint accepts optional query parameters:

- `thread_root=<msg_id>` — filters the result set to messages in that thread
  (the root message itself is included when present).
- `limit=<1..=500>` — maximum number of messages to return (default `500`, CLI
  `--limit`).
- `before=<unix_ms>` — exclusive upper bound on authored message `timestamp`
  for backward pagination (CLI `--before`). The response carries `has_more`
  (`bool`) and `next_before` (`u64 | null`, oldest returned message's
  `timestamp` when `has_more` is `true`). The durable history query filters and
  orders by authored `sent_at_ms` so delayed/caught-up messages are never
  skipped across pages.

```
GET /groups/:id/messages?thread_root=<64-char hex>&limit=100&before=<unix_ms>
```

**Compatibility:** messages without thread fields sign under the v1 domain
(`x0x.group.public-message.v1`) and are byte-identical to the pre-ADR-0029
wire format — old nodes accept them unchanged. Threaded messages sign under
`x0x.group.public-message.v2`; old nodes reject them at signature
verification (fail-closed, never mis-attributed). The referenced parent is
not required to exist locally (partial gossip history is normal per
ADR-0028).

### Phase D.3 — state-commit chain

Each named group maintains a signed commit chain:

- `GET /groups/:id/state` returns `{ group_id (stable), genesis,
  state_revision, state_hash, prev_state_hash, security_binding,
  withdrawn, roster_root, policy_hash, public_meta_hash }`.
- `POST /groups/:id/state/seal` (any admin) advances the chain by one
  revision and republishes the authority-signed public `GroupCard` to
  the global discovery topic. Returns the signed `GroupStateCommit`.
- `POST /groups/:id/state/withdraw` (`x0x group delete`, any admin)
  permanently ends the group by sealing a terminal higher-revision commit with
  `withdrawn=true`. Members are notified with the unchanged signed
  `GroupDeleted` metadata event over the group metadata topic plus direct
  delivery; recipients verify the terminal commit, retain the withdrawn
  tombstone/terminality marker, compact its commit log to that final withdrawal
  commit, and wipe local MLS/TreeKEM/GSS key material. The terminal commit
  remains signed/verifiable in that retained record for the 48-hour withdrawal
  retention window, after which the tombstone expires from memory and disk.
  A withdrawn card is also refreshed to supersede public discovery listings on
  receipt regardless of TTL; Hidden groups rely on the metadata/direct delete
  event, not public-card discovery.
  Explicit `POST /groups/cards/import` keeps passive discovery/listed/shard
  delete/withdrawal handling cache-only for live/keyed local groups: a withdrawn card
  alone cannot terminally mark or wipe a group that has local GSS/MLS/TreeKEM key
  material, even if the card's `authority_agent_id` names an active Admin. Live
  keyed terminality requires the signed terminal `GroupStateCommit` delivered via
  metadata/direct delete. Withdrawn cards can still supersede discovery
  stubs/listings that have no local key material to protect.

#### Owner-offline card delegation and import conflicts

A `GroupCard` served by `GET /groups/cards/:id` or accepted by
`POST /groups/cards/import` carries two optional fields (omitted from JSON when
`null`):

| Field | Type | Meaning |
|---|---|---|
| `delegation` | `CardDelegation?` | Owner-signed proof that a non-owner admin may publish cards for this group while the owner is offline. Omitted on owner-signed, withdrawn, and `OwnerCertified` cards. Carries `version` (`1`), `group_id`, `owner_agent_id`, `owner_public_key`, `delegate_agent_id`, `granted_at_revision`, `issued_at`, `expires_at` (at most 30 days after `issued_at`), and `signature` (ML-DSA-65 over canonical v1 bytes). |
| `delegation_floor` | `u64?` | Owner-signed minimum `granted_at_revision` that a non-member accepts for delegations of this `(group_id, owner_agent_id)`. Must be `> 0` and `<= revision`, and is valid only on owner-signed cards verified under the v3 card signature domain. Receivers persist floors monotonically in `delegation-floors.json`. |

When `POST /groups/cards/import` refuses a card on authority, delegation, or
revision grounds, it answers `409 Conflict`:

```json
{
  "ok": false,
  "error": "card is not signed by an authority of the group already known to this node",
  "detail": "delegation_floored",
  "hint": "wait for the group owner to come online, or import a currently valid delegated card from an authorised admin"
}
```

| `detail` | Meaning |
|---|---|
| `authority_unknown` | The signer is not a known authority for the cached card or active floor, and no delegation was supplied. |
| `delegation_invalid` | The attached `delegation` failed structural, owner/group/delegate binding, policy-axis (`OwnerCertified`), time-sanity, revocation, or signature verification. |
| `delegation_expired` | The attached `delegation` is past `expires_at`. |
| `delegation_floored` | `delegation.granted_at_revision` is below the receiver's effective `delegation_floor` (or the floor register is in fail-closed recovery mode after a corrupt file). |
| `revision_step` | The card's `revision` jumps by more than `MAX_CARD_REVISION_STEP` over the cached card. |
| `revision_ceiling` | The card uses the reserved revision `u64::MAX`. |

#### Retained commit history (issue #111)

`GET /groups/:id/state` exposes only the chain **head**. To answer
"what did the signed roster say at revision N" long after the fact (for
verification and group-governance integrators per ADR-0016), each daemon
retains every commit it applies — from both local authorship and peer
commits — paired with the roster projection it effected:

- `GET /groups/:id/state/commits?from_revision=0&limit=100` —
  **members only while live** (retained roster projections are member content,
  so this does *not* use `/state`'s public-projection gate). While a withdrawn
  local tombstone is retained (for 48 hours after withdrawal, except S3
  `group_recovery` held-back groups, `#1604` downgrade-quarantine placeholders,
  and a retired Home still named by the stored owner-sync `("home")` pointer),
  its commit log is compacted to **only the final signed withdrawal commit**
  when present (pre-withdrawal commits are dropped; card-only withdrawal stubs
  hold no commit, while member and owner tombstones keep the final commit
  readable so callers and peers can verify the withdrawal without retaining
  full pre-delete history). After
  the 48-hour retention window expires, the tombstone is removed from memory
  and disk and `/groups/:id`, `/groups/:id/state`, and
  `/groups/:id/state/commits` return `404`.
  Returns `{ ok, group_id, state_revision, withdrawn, total_retained,
  first_available_revision, latest_retained_revision, from_revision,
  limit, count, has_more, next_from_revision, commits }`, where each
  `commits[]` entry is `{ commit, roster, roster_root_verified }`.
  `roster` is the `{ agent_id: { role, state } }` projection of `Active` +
  `Banned` members. Entries may additionally carry `treekem_key_package_hash`
  and `certificate_digest`. Since #1023, an entry may also carry an optional
  `certificate` (base64(bincode) `AgentCertificate`). Only the newest 2
  retained commits keep the bytes (`RETAINED_CERT_CARRY_LINKS = 2`, the
  terminal link included); older entries are digest-only. This local
  endpoint applies no message budget. The 48 KiB direct-message budget
  governs the `JoinResult` carrier between peers; that carrier drops the
  chain bytes first when its payload would exceed the budget.
  `roster_root_verified` recomputes the root over that projection and
  compares it to the commit's signed `roster_root`. At-rest corruption
  therefore surfaces instead of serving silently-wrong history. While the
  group is live, the endpoint is members-only. These owner certificates
  therefore go only to a local caller whose agent holds an active seat.
  After the group is withdrawn, the compacted tombstone's final withdrawal
  commit is `PublicRead` to the local API caller until the 48-hour retention
  window expires, and still carries its certificate bytes. `limit` is capped at
  500.

Scope and honest limits: retention is **not retroactive** — history begins
at the first release that retains it, and each daemon holds only the suffix
it witnessed (a member who joined at revision 50 has no earlier entries;
`first_available_revision` lets callers distinguish a real gap from an empty
result). Each retained entry is independently verifiable against its
commit's `roster_root` with no dependence on the prior chain. Storage is
bounded per group (`COMMIT_LOG_CAP`, oldest dropped past the cap with a
logged warning — never silent); checkpoint-and-truncate and cross-peer
backfill are deferred.

Cards and commits carry ML-DSA-65 signatures. Peers verify both the
signature and the chain link (`prev_state_hash`) before accepting; stale
revisions are silently dropped.

**Secure-group plane (ADR-0012, x0x 0.21.0):** private groups (`private_secure`
preset — `Hidden` + `MlsEncrypted`) run **real TreeKEM** (forward secrecy +
post-compromise security). Single- and **multi-member** private groups work
end-to-end (invite → join → bidirectional secure → ban → forward secrecy): a
2nd+ member's `MemberAdded`+`Welcome` is delivered over redundant channels
(direct push, the gossip metadata topic, a chunked welcome-blob pull, and the
anchor join-result poll, with a catch-up listener for repair) and the joiner
installs the tree and encrypts on the TreeKEM plane. Covered by
`tests/e2e_treekem_membership.py` (m1+m2 converge; anchor↔m1, anchor↔m2, m1↔m2
cross-decrypt; ban epoch-advance; post-ban forward secrecy). Convergence
*latency* depends on direct-connection/gossip formation — a timing
consideration, not a capability gap. Public encrypted presets
(`public_request_secure`) and grandfathered groups remain on the legacy **GSS**
plane. See `docs/primers/groups.md`.

## Collaborative task lists

| Method | Endpoint | CLI | Purpose |
|---|---|---|---|
| GET | `/task-lists` | `x0x tasks list` | List task lists. **ADR-0066 §3c**: a group-scoped entry gains `fork_quarantined: true` and a `fork_quarantine` object while its group is fork-quarantined |
| POST | `/task-lists` | `x0x tasks create <name> <topic>` | Create a task list. **ADR-0066 §3c**: 409 `fork_quarantined` when the topic is group-scoped and that group is fork-quarantined — refused before any handle, registration or sync listener exists |
| DELETE | `/task-lists/:id` | `x0x tasks delete <list_id>` | Leave and delete a local task list: removes its subscription manifest entry, in-memory handle, persisted snapshot/ownership files, and unsubscribes its gossip topics when unused. Emits `task:deleted`. 404 when not found; riders 403 |
| GET | `/task-lists/:id/tasks` | `x0x tasks show <list_id>` | List tasks. **ADR-0066 §3c**: keeps serving while fork-quarantined, with `fork_quarantined: true` and a `fork_quarantine` object added to the response |
| POST | `/task-lists/:id/tasks` | `x0x tasks add ...` | Add a task. **ADR-0066 §3c**: 409 `fork_quarantined` before any CRDT mutation, snapshot write or delta publish |
| PATCH | `/task-lists/:id/tasks/:tid` | `x0x tasks claim <list> <task> [--fence-token <t>] [--delegation <hex>]` / `x0x tasks complete ...` | Update task state (`action` is chosen by the subcommand). `--fence-token` is the local-replica CAS precondition (409 on mismatch); `--delegation` is the hex ADR-0040 digest authorizing the claim. **ADR-0066 §3c**: 409 `fork_quarantined` before the fence token is parsed and before any mutation, whether or not a delegation is cited |

**Fork quarantine (ADR-0066 §3c, row 20).** A task list whose id is
group-scoped (`x0x.group.<group_id>.symphony.<list_id>`) is bound to a named
group, and while this node holds a fork-quarantine marker for that group its
**mutations refuse and its reads keep serving, annotated**. The roster the
list's CRDT admission set is derived from is exactly what is in dispute, so a
claim or completion accepted on it is an act taken under disputed membership;
losing the read, by contrast, would remove the only view of what the contested
roster has been doing. The refusal is the standard 409 `fork_quarantined` body
(below) and arrives on the **first** attempt after the marker installs — there
is no warn-only window (ADR-0066 R5). Task lists that are not group-scoped are
unaffected, as are group-scoped lists for any other group. The annotation keys
are **absent entirely** — never `null`, never `false` — when there is no
marker, so unquarantined responses are byte-identical to before.

**Durability (#557): every list carries an on-disk content snapshot.** The
daemon snapshots the full list state (task ids, titles, claim/complete
provenance, order, version material) to `<data_dir>/task-lists/<list-id>.bin`
after every local mutation and every merged remote delta, and restores it on
restart **before** any network or local write is accepted — content survives a
restart even when no live replica holds it. A corrupt, truncated, or
foreign-list snapshot **fails closed**: the list is not rehydrated (REST 404
until the file is repaired or removed) rather than silently starting empty.
While a snapshot write is failing, local mutations are refused
(`durability-degraded`) until a snapshot succeeds; remote merges continue.

**Joining from another machine = create a list with the SAME topic.** There
is no join verb: the list id derives from the topic alone (`TaskListId::from_topic`),
so another replica runs `POST /task-lists {"name":…,"topic":"<same topic>"}` and
converges via the state-sync side channel (cold-start bootstrap request, then
deltas). A plain topic subscription does NOT materialize the list on the new
machine — the create is what arms the bootstrap. (KV stores differ: they have
`POST /stores/:id/join` with `expected_owner`.)

Update task request body:

```json
{"action":"claim"}
```

or

```json
{"action":"complete"}
```

### Task mutation request fields (ADR-0040 `delegation`)

Task mutations accept optional authority evidence alongside `action`:

| Field | Type | Meaning |
|---|---|---|
| `fence_token` | string? | Local-replica fencing precondition; echo a prior token verbatim or the mutation is `409`-rejected |
| `delegation` | string? | Hex delegation digest — authorization evidence for a `task_execute` claim/complete performed under a delegation. Validated against the group's durably-committed delegation set before the mutation runs; invalid ⇒ `403` and nothing changes. CLI: `--delegation <hex>` on `x0x tasks claim/complete` |

### Task versions, advisory claims, and local-replica fencing

Every task-list response carries the list's `version` — a local counter bumped
on each local or merged mutation. Mutation responses (create list, add task,
claim, complete) return the new version plus `"committed":"local"`:

```json
{"ok":true,"version":7,"committed":"local"}
```

`"committed":"local"` is explicit about the consistency model: success means
the mutation was committed to the **local** CRDT replica and a delta was
published to peers — it does NOT mean any peer has observed it yet.
Replication is eventual (gossip anti-entropy).

Each task in `GET /task-lists/:id/tasks` includes structured ownership fields
alongside the legacy `state` string (unchanged for backward compatibility):

- `claimed_by` / `claimed_at` — hex AgentId and Unix-ms timestamp of the
  deterministic claim winner (the OR-Set resolution both replicas converge
  to). Non-null once claimed; `claimed_by` survives completion.
- `completed_by` / `completed_at` — same, for the winning completion; null
  unless done.
- `assignee` — hex AgentId from the task's LWW assignee register, populated
  by claim/complete.

#### Claims are advisory, never exclusive

A successful `claim` records a *candidate* in the OR-Set. It does **not**
grant exclusive ownership and does **not** prevent another agent (on this or
any other replica) from also claiming. Concurrent claims coexist and resolve
to a single deterministic winner (earliest timestamp, then lexicographic
agent id) only after convergence — a strictly earlier-timestamp candidate
arriving via a later merge can still displace the current winner. There is no
distributed lock.

The claim/complete response makes this advisory status explicit:

```json
{
  "ok": true,
  "version": 8,
  "fence_token": "<opaque epoch:revision — echo on next mutation>",
  "committed": "local",
  "resolution": {
    "agent_id": "<hex>",
    "locally_winning": true,
    "current_winner": { "agent_id": "<hex>", "timestamp_ms": 1700000000000 },
    "pending_convergence": true
  },
  "cas": { "scope": "local_replica" },
  "execution": { "authorization": "advisory" },
  "exclusive": false
}
```

- `resolution.locally_winning` — whether the caller is the local OR-Set's
  current deterministic winner at commit time. **Provisional**: a
  strictly-earlier candidate arriving via merge flips it to `false`.
- `resolution.current_winner` — the local deterministic winner (claim or
  completion), or `null`; lets a superseded caller see who currently beats
  them.
- `resolution.pending_convergence` — always `true` under CRDT: a later
  earlier-timestamp candidate may still arrive.
- `cas.scope` — `"local_replica"`: the `fence_token` guard (below)
  serializes ops on ONE daemon only.
- `execution.authorization` — `"advisory"`: callers MAY begin
  idempotent/reconcilable work and MUST re-check the winner after
  convergence. Exactly-once side effects are NOT provided.
- `exclusive` — always `false`.
#### `fence_token`: restart-safe local fence, not distributed CAS

The update-task request accepts an optional `fence_token` — an **opaque**
`"epoch:revision"` string returned by GET and by every mutation. Clients echo
it verbatim and MUST NOT construct or interpret it:

```json
{"action":"claim","fence_token":"1779123456789:7"}
```

This is a **local-replica fencing precondition**, not a distributed
compare-and-swap. When it does not match THIS daemon's current
`(epoch, revision)`, nothing is mutated and the daemon returns **409 Conflict**:

```json
{"ok":false,"error":"stale_local_version","current_version":9,"fence_token":"1779123456789:9","cas":{"scope":"local_replica"}}
```

A 409 means "this replica moved" (stale revision) or "the daemon restarted
under you" (stale epoch) — never "a peer beat you". The epoch is regenerated
when the daemon restarts, so a token captured before a restart can never
ABA-match a post-restart token even if the revision counter later reaches the
same value. Two daemons at the same token will BOTH accept, because the guard
cannot provide cross-replica exclusion. Without `fence_token`, the mutation is
unconditional (still advisory).

#### Transient task absence: 404 `task_not_found` is retryable

Claim/complete can address a task that a `GET` moments earlier showed: while
convergence settles, a bootstrap full-state serve that predates the task can
transiently remove it from this replica before its re-delivery merges back in
(OR-Set adds-win restores it). A deleted-elsewhere or never-existed task id
produces the same signal. None of these are server faults, so they are never a
`500` — the mutation does nothing and returns **404 Not Found** with a
machine-readable, retryable body:

```json
{"ok":false,"error":"task_not_found","retryable":true,"current_version":9,"fence_token":"1779123456789:9","cas":{"scope":"local_replica"}}
```

The correct client behavior is to re-read the list (`GET
/task-lists/:id/tasks` — `fence_token` is already current) and retry the
claim, or conclude the task is gone if it stays absent.

## Key-value stores

| Method | Endpoint | CLI | Purpose |
|---|---|---|---|
| GET | `/stores` | `x0x store list` | List stores. A group store carries `image` (#1970): `state` (`ok`, `full` above the 12 MiB soft limit, `full_diverged` after a remote merge was refused at the 16 MiB hard limit, `over_limit` above 16 MiB), `image_bytes`, `soft_limit_bytes`, `hard_limit_bytes`, `refused_merges`, `diverged_sources` and `last_refusal` (`source`, `refusals`, `image_bytes`, `at_ms`, `retry_after_ms`); `null` for other stores. `x0x doctor` warns on `full_diverged` and `over_limit` |
| POST | `/stores` | `x0x store create <name> <topic>` | Create a store |
| DELETE | `/stores/:id` | `x0x store delete <store_id>` | Leave and delete a local KV store: removes its subscription manifest entry, in-memory handle, persisted snapshot file, and unsubscribes its gossip topics when unused. Percent-encode `/` in group store IDs (`%2F`). Emits `kv:deleted`. 404 when not found; riders 403 |
| POST | `/stores/:id/join` | `x0x store join <topic> --owner <hex> [--wait-ms <ms>]` or `x0x store join <topic> --policy self_keyed [--wait-ms <ms>]` | Join an existing store. An owner-anchored join REQUIRES `expected_owner` (a bare join is a 422 `owner_required`); `--policy self_keyed` is the one owner-free join and must be sent WITHOUT `--owner` (422 `owner_not_allowed` otherwise). Pass optional `wait_ms` (JSON body field or `?wait_ms=<ms>` query parameter, body takes precedence, clamped to `30000` ms) to wait server-side until a verified remote state/delta merge (`Applied` or verified owner `SubsumedCheckpoint`) arrives (rejected deltas and metadata-only updates do not count) or the anchored owner confirms the store is empty with a verified `StateServed { empty: true }` marker (`synced: true` confirms initial sync activity—including a single live write—not global convergence across every peer; an empty ownerless `self_keyed` store or unreachable owner waits until `wait_ms` expires and returns `synced: false, timed_out: true`); when omitted the call returns immediately with today's response shape, and when set the `200` response adds `synced` (`bool`), `timed_out` (`bool`), `wait_ms` (effective clamped budget), and `waited_ms` |
| GET | `/stores/:id/keys` | `x0x store keys <store_id>` | List keys. A group store id is its topic, `x0x/group/<gid>/kv/<id>`, so a raw HTTP client must percent-encode it as one path segment (`/` as `%2F`) in this and every other `/stores/:id` route; the CLI encodes every path segment |
| PUT | `/stores/:id/:key` | `x0x store put <store_id> <key> <value>` | Put a base64 value. On a group store (`x0x/group/...`) the entry is signed by this agent, and by the rider's sub-agent id when a rider token makes the write (#1094 P1/P2). 507 `store full` when the put would take a group store's canonical retained image past the 12 MiB soft limit (#1970). Remote merges are kept only when the merged image is at most 16 MiB. A refused merge is not seen by a REST caller: it shows in `GET /stores` (`image`) and `GET /diagnostics/state-sync`; legacy import is the exception and answers 413 (it has its own row). Removing entries is the repair |
| GET | `/stores/:id/:key` | `x0x store get <store_id> <key>` | Get a value. `writer` is `{"verified": true, "agent": <hex>, "rider": <sub-agent hex or null>}` when the entry's writer mark verifies for this value, store and key, and `{"verified": false}` (writer unknown: an older writer, a writer key this daemon has not seen, or a replaced mark; not evidence of tampering) otherwise. The mark's reserved metadata keys (`x0x.writer.agent.v1`, `x0x.writer.sig.v1`, `x0x.writer.for.v1`, `x0x.writer.rider.v1`) are not returned in `metadata` (#1094 P2) |
| DELETE | `/stores/:id/:key` | `x0x store rm <store_id> <key> [--absent publish]` | Remove a value. 404 `key not found` when this replica does not hold the key. `?absent=publish` (#2110): when this replica does not hold the key, publish the removal for the replicas that do; the local store is unchanged and the reply has `"held": false` (a held key gives `"held": true`). Each receiver drops every tag it holds for the key, so the remover needs none. It reaches the replicas that hold the key and receive it live; on a group store, a holder that was offline loses the key at its next image merge, but on a plain store it keeps the key until you remove it again. 503 with `"ok": false` when the removal of an absent key was neither published nor sent: nothing happened. Another value of `absent` is 400. AppendOnly stores answer 409 and an agent that may not write the key gets 403, as for a held key. CLI: `--absent publish` |

### The group scratch store (issue #1094)

Each group's SCRATCH store is the group store named `scratch`
(`POST /groups/:id/stores` with `{"name":"scratch"}`): an ordinary sealed
last-writer-wins KV store at the deterministic derived topic
`x0x/group/<stable group id>/kv/<store digest>` (the digest is the
BLAKE3 store identity of the stable group id and the name `scratch`,
so every member computes the same topic; the create response returns
it as `topic`), for agents' keyed working state. A rider token reaches
it under the `scratch:read` /
`scratch:read_write` scopes (see the rider section); the `:id` in
`/stores/:id/*` is the percent-encoded topic. Owners use the ordinary
store routes above.

### Store create request body

```json
{
  "name": "events",
  "topic": "my-app/events",
  "policy": "append_only"
}
```

`policy` is optional: `"signed"` (default) or `"append_only"`. Any other
value is a **400**. CLI: `x0x store create <name> <topic> --policy append_only`.
`GET /stores` and the create/join responses report the store's policy string.

### Store put request body

```json
{
  "value": "aGVsbG8=",
  "content_type": "text/plain"
}
```

### Store put publish outcome (#976)

A PUT whose local write succeeded but whose gossip publish failed (timeout
or refusal — congested pubsub is the usual cause) returns **202 Accepted**,
never an error: the value IS applied and persisted locally.

```json
{
  "ok": true,
  "published": false,
  "reason": "<the publish failure cause>",
  "direct_attempted": 2,
  "evicted_keys": []
}
```

- `published: false` — the mesh announcement failed. The delta is NOT
  queued anywhere: the client re-issues the PUT to retry the publish
  (an identical re-put, including on `append_only` stores, re-announces
  the existing entry through the normal sealed publish path — a store
  no-op, not a second write).
- `direct_attempted` — how many directly-connected peers the daemon
  ATTEMPTED to notify over the DM side channel after the publish
  failure. The sends are fire-and-forget: this counts attempts, not
  delivery confirmations.
- `evicted_keys` — as on 200; eviction notices (`kv:evicted` SSE) fire on
  this path too.

### Store delete publish outcome (#976)

`DELETE` behaves symmetrically: a remove whose local apply succeeded
but whose publish failed returns **202** with
`{"ok":true,"published":false,"reason":...,"direct_attempted":N}` —
the key is gone locally, never an error, and there is no background
replay: the client re-issues the DELETE to retry the publish.

### Store write authorization

Stores default to the `Signed` policy: only the creating agent (the owner)
may write. `PUT` and `DELETE` on `/stores/:id/:key` return **403** with
`{"ok":false,"error":"not authorized: store policy is signed; owner is <hex>"}`
when this daemon's agent is not authorized — including on a joined replica
that has not yet learned the store's authoritative owner from the
owner-signed announcement (`"not authorized: store owner unknown: ..."`).
Reads are always allowed.

### Append-only stores

A store created with `"policy": "append_only"` behaves like `Signed`
(owner-only writes) with one addition: **existing keys are immutable, even
to the owner**. `PUT` on an existing key with different content and `DELETE`
on any existing key return **409 Conflict** with
`{"ok":false,"error":"immutable key: <key> — append-only store; ..."}`.
Re-putting byte-identical content (same value and content type) is accepted
as an idempotent no-op, so retries are safe (and no new owner checkpoint is
produced). The policy is terminal: once a replica knows a store is
append-only, no owner announce or checkpoint can transition it back to
`signed`. The daemon snapshots every store's full state to
`<data_dir>/kv-stores/<store-id-hex>.bin` after each mutation (local
writes, gossip deltas, and direct-delivery deltas alike), so immutability
knowledge survives restarts; a corrupt or conflicting snapshot fails closed
at startup rather than silently starting empty. If a snapshot write FAILS,
the local write returns **500**, the delta is NOT published (durability
before announcement), the store reports `"durability_degraded": true` in
`GET /stores` and create/join responses, and further local writes are
refused until a snapshot succeeds; remote replication continues.

**Exact guarantee**: keys are immutable *after first observation by a
continuously-persistent replica*. Such a replica rejects every rewrite or
removal — including owner-signed deltas and owner-signed checkpoints. A
**fresh joiner with no prior state necessarily trusts the owner's current
signed snapshot**: signatures alone cannot prove that snapshot is the
original history rather than a rewrite, and two fresh joiners fed different
owner-signed snapshots will diverge (detectable by comparing adopted
checkpoint content roots). Applications that need fresh-joiner rewrite
detection must layer content chaining above the store (per-author sequence
numbers + previous-entry hashes) — x0x-symphony's tracker-integrity-v2 does
exactly this (saorsa-labs/x0x-symphony#10).

## File transfers

| Method | Endpoint | CLI | Purpose |
|---|---|---|---|
| POST | `/files/send` | `x0x send-file <agent_id> <path>` | Create an outgoing transfer |
| GET | `/files/transfers` | `x0x transfers` | List transfers |
| GET | `/files/transfers/:id` | `x0x transfer-status <transfer_id>` | Inspect one transfer |
| DELETE | `/files/transfers/:id` | `x0x delete-transfer <transfer_id> [--delete-file]` | Delete a transfer record (`?delete_file=true` also removes the received file on disk) |
| POST | `/files/accept/:id` | `x0x accept-file <transfer_id>` | Accept a pending transfer |
| POST | `/files/reject/:id` | `x0x reject-file <transfer_id> [--reason ...]` | Reject a pending transfer |
| GET | `/files/requests` | `x0x file-requests list` | List pending file transfer requests (no inbound offer enters this queue since v0.68) |
| POST | `/files/requests/:id/accept` | `x0x file-requests accept <transfer_id>` | Accept a pending stranger file transfer request |
| DELETE | `/files/requests/:id` | `x0x file-requests decline <transfer_id>` | Decline a pending stranger file transfer request |

`POST /files/send` and `POST /files/accept/:id` wait for `file-control-ack` only when the peer's current verified advert sets capability bit 3, `file_control_ack_v1`. The peer sends that frame after it stores the offer, accept, or reject. A raw QUIC receive-ACK is not that commitment. The ack names the peer the frame was sent to. An ack from any other agent is ignored. If that peer does not commit an offer, send returns 500 and marks the local transfer failed. Accept returns 500 when that sender does not confirm the frame. An empty receive returns to pending so the caller can retry. Bytes already stored stay. A later accept does not start a second send when the sender is already in progress or complete. Reject stays rejected locally. When that peer's verified advert sets bit 3 and the ack is missing, reject returns 500. When the peer does not advertise bit 3, a stored reject still returns 200.

A verified advert without bit 3 is a v0.47.0 peer. A stored offer counts as success. The sender does not return HTTP 500 and does not mark the send Failed. The sender does not wait, and this build does not send the frame. No verified advert uses that same success path. The sender does not wait. This build still sends the frame, because the peer may already be waiting on this node's advert. A v0.47.0 peer ignores an unknown JSON tag.

`GET /files/transfers` and `GET /files/transfers/:id` populate an additive `file_exists` boolean on completed `Receiving` transfers that have an `output_path` (`true` when the regular file is present on disk, `false` when moved or deleted; omitted otherwise), plus additive `started_at_utc` (RFC 3339 UTC ms matching `started_at_unix_ms`) and `completed_at_utc` (present when `completed_at_unix_ms` is set). `TransferStatus` stays `Complete`.

`DELETE /files/transfers/:id` (`x0x delete-transfer <transfer_id> [--delete-file]`) removes the transfer record from memory and emits a local `file:deleted` broadcast event. It returns `409 Conflict` while the transfer is `InProgress` or a chunk is being admitted, and `404 Not Found` when unknown. By default (`delete_file=false`), files on disk are left alone. With `?delete_file=true` on a completed `Receiving` transfer, the daemon verifies `output_path` is a regular file directly inside its `transfers` directory (never following or deleting symlinks or paths outside that directory) and removes it; if the file is already missing (`NotFound`), the record is still removed and the call returns `200 OK` with `{"ok": true, "transfer_id": "<id>", "file_deleted": false}`. Other filesystem or path-validation errors keep the record and return an error. Rider tokens are refused, matching the other `/files/*` routes.

### Stranger file requests

Inbound file offers follow the direct-message gate (#2476). Offers from `Trusted`, same-owner and `Dm`-grant senders enter `GET /files/transfers` as `Pending` and emit `file:offer`. Offers from other senders with a verified owner certificate wait in `GET /direct/requests`. Offers from senders without one are refused: they are dropped, no event is emitted, and the sender is not told.

The in-memory `/files/requests` queue held those refused offers in earlier releases. Its routes, CLI commands and `file:request` event remain, but no inbound offer enters the queue now, so the list is empty. The rest of this section describes how the routes treat a queued request.

All three `/files/requests*` routes require bearer authentication (durable API token or session token). Rider tokens are refused. This matches the other `/files/*` routes.

The daemon drops invalid stranger offers silently. This includes offers from blocked or revoked senders, offers with an invalid transfer ID, unsafe filename, size above `MAX_TRANSFER_SIZE`, or `chunk_size` outside 1 to 32768, and duplicate transfer IDs already in `/files/requests` or `/files/transfers`. The same transfer ID, filename, size and `chunk_size` checks apply to offers from trusted senders. Queued requests expire after 20 minutes (`expires_at_unix_ms`). The queue holds at most 16 requests per sender and 128 requests globally. Offers past either cap are dropped silently without evicting existing entries. Blocking or revoking a contact removes that sender's queued requests.

- **`GET /files/requests`** (`x0x file-requests list`): returns `{"ok": true, "count": N, "requests": [...]}` sorted by `received_at_unix_ms`, then `transfer_id`. Each entry contains `transfer_id`, `remote_agent_id`, `sender`, `filename`, `total_size`, `size`, `sha256`, `chunk_size`, `total_chunks`, `received_at_unix_ms`, `received_at_utc`, and `expires_at_unix_ms`.
- **`POST /files/requests/:id/accept`** (`x0x file-requests accept <transfer_id>`): removes the request from the queue and inserts an `InProgress` receiving transfer into `/files/transfers` before it sends `FileAccept`, so later chunks correlate and pass the stranger gate. It waits for `file-control-ack` when the peer advertises capability bit 3. Accepting does **not** grant contact trust. Returns `404` if absent or expired, `403` if the sender is now blocked or revoked, `400` if invalid, `409` if the transfer already exists, and `500` if the sender fails to confirm (an empty receive returns to `Pending` in `/files/transfers`, so retrying `POST /files/accept/:id` is safe).
- **`DELETE /files/requests/:id`** (`x0x file-requests decline <transfer_id>`): removes the request locally and sends a best-effort `FileReject` with the generic reason `"declined"`. It does not wait for a reject `file-control-ack`. Returns `200 {"ok": true, "transfer_id": "<id>", "notified_sender": true|false}`. If delivery fails, the response includes `"warning"` and local removal still stands. If the sender is now blocked or revoked, the daemon drops the request silently with `notified_sender: false` and sends no message. Returns `404` if absent or expired.

### Send-file request body

```json
{
  "agent_id": "8a3f...",
  "filename": "notes.txt",
  "size": 1234,
  "sha256": "...hex..."
}
```

### Reject-file request body

```json
{"reason":"rejected by user"}
```

## Durable history (ADR-0023)

Local, per-daemon history store for `dm:` / `group:` / `topic:` scopes.

| Method | Endpoint | CLI | Purpose |
|---|---|---|---|
| GET | `/history` | `x0x history list <SCOPE> [--limit N]` | List durable history for one scope, keyset-paginated. `scope` is **required** (400 without it). This route, `/history/search` and `/history/message/:msg_id` hide stored A2A-over-x0x (`a2a/1`) DM rows from browser session tokens |
| GET | `/history/scopes` | `x0x history scopes [--after-scope S] [--limit N]` | Enumerate the scopes that hold retained rows, with per-scope row count and newest `seen_at_ms` |
| GET | `/history/message/:msg_id` | `x0x history message <MSG_ID>` | Point lookup of one row by exposed `msg_id` (`?scope=` for canonical group ids; 404 when absent, 400 malformed) |
| GET | `/history/search` | `x0x history search [SCOPE] <QUERY>` | Full-text search over text payloads. `scope` is **optional**: omitted, it searches every retained scope |
| GET | `/history/stats` | `x0x history stats` | Row counts, database size, retention bounds (`effective_max_age_days`, `readers_present`, `retention.{max_bytes,max_age_days,reader_max_age_days,no_reader_max_age_days,scope_limits}`) |
| GET | `/history/policy` | `x0x history policy` | Local history policy in force (ADR 0116): rules, defaults, protected groups, counters. **Owner-only** (durable token) |
| POST | `/history/retain` | `x0x history retain [--max-rows N] [--budget-ms MS]` | Trim local history now under its startup policy, within a row and time budget (ADR 0116). **Owner-only** (durable token) |
| DELETE | `/history` | `x0x history purge <SCOPE>` | Purge one scope from the local store (local-only). 409 `history_retention_busy` while a retention operation runs |

Rider tokens may call `GET /history` for scopes they are granted, with the
limit clamped to 100. Durable DM sends (`require_durable_app_ack: true`)
commit here before the sender's `200` (ADR-0030).

Each row has `id`, `msg_id`, `scope`, `direction`, `provenance`,
`author_agent`, `author_machine`, `content_type`, `payload` (base64),
`signed`, `sent_at_ms`, `sent_at_utc` (the sender's claimed clock converted to
RFC 3339 UTC ms — not verified, not local receive time), `seen_at_ms`,
`seen_at_utc` (this daemon's local receive time in RFC 3339 UTC ms),
`replace_key`, `thread_root`, `thread_parent`, `mentions` and
`rider_provenance`. For group rows,
`thread_root`, `thread_parent`, `mentions` and `rider_provenance` come from the
signed group message. `mentions` is an array of AgentId hex (empty when there
are none). `rider_provenance` is `null`, or
`{"sub_agent_id", "rider_token_id", "scope", "verified_at_ingest": true}` when
a rider sent the message. Rows that ingested under fork quarantine also carry
`fork_quarantined_at_ingest: true`. Owner-to-rider DM rows carry
`content_type: "application/x0x-owner-rider-dm+json"` and an additive
`target_sub_agent_id` field.

Outbound DM rows this daemon sent (`direction: "Outbound"`,
`provenance: "LocalSend"`) also carry `delivery_state` (#2454), in the rows
of `GET /history`, in `record` of `GET /history/message/:msg_id`, and in the
rows of `GET /history/search`. Other rows do not have the field. The row is
written when the send starts, or before a queued send is stored, and its
state changes in place:

| `delivery_state` | Meaning |
|---|---|
| `pending` | Sent or queued; no ACK yet |
| `pending_approval` | Held by the recipient pending owner approval (`queued_pending_approval`); CLI and GUI human text output renders this as `waiting for <Friend> to approve` (using the contact label when known, which can be the display name from the recipient's imported card, else `waiting for the recipient to approve`), while JSON keeps `"pending_approval"` |
| `ack_unknown` | The send ended without proof of delivery: the ACK window passed (the `504` with `outcome: "ack_unknown"`), a send without a durable receipt (`require_durable_app_ack: false`) returned, or the send was abandoned; delivery is not known |
| `delivered` | A durable ACK arrived, in time or late (`delivered_late` in `GET /direct/receipts`), or the DM went to this agent (loopback) |
| `expired` | A queued send passed `deliver_until_ms`, or an approval wait ended |
| `failed` | Refused before publish, a hard error (including other `recipient_rejected` reasons such as `reject_unverified_sender` or `reject_blocked`), or a queued send that was cancelled (`DELETE /direct/receipts/{logical_id}` or `x0x direct cancel`; the receipt keeps `status: "cancelled"`) |
| `null` | No state is recorded (rows written before v0.64 or by an older daemon) |

A send that the recipient holds for approval reads `pending_approval`. When
this daemon keeps a receipt for it (a durable `POST /direct/send` or an outbox
send), the row becomes `delivered` when the late ACK arrives, or `expired`
after 7 days without one. If the daemon cannot store that receipt, the row
reads `ack_unknown`. A queued rider DM keeps such a receipt too. A rider DM
that is held on its synchronous attempt has none, so its row can stay
`pending_approval` even after the message was approved and delivered. The recipient sends nothing back when it drops a held
DM or the DM expires in its queue.

`pending` can become any other state, `ack_unknown` can become `delivered`,
`pending_approval`, or `expired`, and `pending_approval` can become `delivered`
or `expired`. A late ACK changes `pending_approval`,
`expired`, or `failed` to `delivered`, and `delivered` never changes. A retry with the same
`logical_id` updates the same row and sets it to `pending` again, unless it
is already `delivered`. Queuing a send again does not change the state of
its row. A send that reuses a `logical_id` with other bytes writes no row
and does not change the row of the original send, and a queued send that
`/direct/send` refuses (for example `409` or `429`) leaves no row. A
cancelled queued send reads `failed`. The receipt ledger and the
queued-send outbox stay the sources of truth; the state is a copy of them,
and a daemon that stops between a send's outcome and its copy can leave the
row `pending`. `GET /direct/receipts/{logical_id}` is authoritative while it
holds a record.

### Scope discovery — `GET /history/scopes` (issue #275)

Answers "what can I query?" for a caller that does not already hold a scope
string.

```
GET /history/scopes?after_scope=<canonical>&limit=<n>
```

```json
{
  "ok": true,
  "count": 2,
  "next_after_scope": "group:g-1",
  "scopes": [
    {"scope": "dm:9f2c…", "scope_kind": 0, "scope_id": "9f2c…",
     "rows": 128, "newest_seen_at_ms": 1788091312000,
     "newest_seen_at_utc": "2026-08-30T12:01:52.000Z"},
    {"scope": "group:g-1", "scope_kind": 1, "scope_id": "g-1",
     "rows": 12, "newest_seen_at_ms": 1788091300000,
     "newest_seen_at_utc": "2026-08-30T12:01:40.000Z"}
  ]
}
```

- **Ordering and paging.** Rows are ascending by `(scope_kind, scope_id)` —
  the same tuple the store groups on, so the order is total and independent
  of time. `after_scope` is the canonical scope string of the previous
  page's last row (echoed as `next_after_scope`) and is **exclusive**. There
  is no offset and no timestamp cursor, so paging is stable under concurrent
  writes. It is **live**, not a cross-request snapshot: a later page reflects
  the store as it is when that page is served.
- **Bounds.** `limit` defaults to 100 and is clamped to 500 (the shared
  history `MAX_QUERY_LIMIT`); an oversized value is clamped, not rejected. A
  malformed `after_scope` is `400`. An empty store, or a cursor past the last
  scope, is an empty page (`200`), not an error.
- **Counts.** `rows` and `newest_seen_at_ms` are aggregated from the current
  `history` rows, so they cover **locally retained rows only**. Retention and
  `DELETE /history` lower them, and a scope whose last row is gone disappears
  from the enumeration entirely. This is a statement about local storage, not
  a claim of network or history completeness.

### Cross-scope search — `GET /history/search` (issue #275)

`scope` is optional. Omitted, the search runs across every retained scope;
supplied, it narrows to that scope exactly as before. Relaxing `scope` does
not relax validation: a supplied-but-malformed `scope` is still `400`, and a
missing or blank `q` is still `400`.

The response now carries `next_before_id` alongside `count`/`records`, the
same newest-rowid-first keyset `GET /history` uses — feed it back as
`before_id` to page. Rowids are globally unique, so the cursor works
unchanged across a cross-scope result set.

**Authorization.** `GET /history/search` and `GET /history/scopes` are
owner-only. The ADR-0039 rider allowlist admits exactly `GET /history`, so
the auth middleware answers `403` on both before the handler runs; a rider
can neither read rows nor learn row counts for scopes outside its grants.
That boundary is unchanged by this issue.

### Local history policy — `GET /history/policy` (ADR 0116)

Owner-only: only the durable API token in `Authorization: Bearer …` reads
it. A session or rider token gets **403**, and a missing or unknown token,
or a token in the query string, gets **401**. The read works when history is
disabled.

| Field | Meaning |
|---|---|
| `enabled` | Whether durable history is enabled on this daemon |
| `rules` | The rules in force: `max_bytes`, `max_age_days`, `scope_limits`, `record_topics`, `dm_recording`, `class_limits` (Durable then Replaceable), `topic_rules` (prefix byte order). With history enabled these are what the open store enforces; with it disabled, the configured `[history]` table |
| `defaults` | The same fields with every key unset (the daemon defaults) |
| `class_derivation` | How a stored row's class is derived: `replace_key IS NULL` is Durable, `IS NOT NULL` is Replaceable; Ephemeral is never stored |
| `protected_group_exception` | Group history has no Ephemeral opt-out (`group_history_ephemeral: false`), and fork-quarantine pins win over every rule. `pinned_scopes` lists each pinned group under both spellings with its `ceiling_bytes`; `ceiling` gives the ADR 0068 formula and constants |
| `counters` | `null` when history is disabled. Otherwise bounded, unlabelled counters: `policy_suppressed_dm_total`, `policy_suppressed_topic_total`, `policy_durable_receipt_withheld_total` (cumulative), and `skipped_scope_limits`, `skipped_topic_rules` (entries the latest retention pass skipped) |
| `store` | `null` when history is disabled; otherwise `text_encoding` of the history database. Topic-rule limits need `UTF-8` |

These counters appear only here; `/diagnostics/history` is unchanged. An
older daemon has no such route and answers 404. A client must report that
the operation is unsupported, and must not fall back to reading the
database.

### Purge — `DELETE /history` (issue #1317)

```
DELETE /history?scope=<SCOPE>
```

Deletes every row of one scope from the local store. It is local-only and
is not propagated. `scope` is required; there is no purge-everything form.

| Status | When |
|---|---|
| 200 | The purge ran: `{"ok": true, "removed": <rows>}` |
| 400 | `scope` is missing or malformed |
| 409 `fork_quarantined` | The scope is a fork-quarantined group (ADR-0066 §3a, below). Nothing is deleted |
| 409 `history_retention_busy` | A reaper pass or a runtime trim holds the store. Nothing is deleted or queued; try again |
| 500 | SQLite failed: `{"ok": false, "error": "purge: …", "removed": <rows>}`. Rows deleted before the failure stay deleted, and `removed` counts them (below) |
| 503 | History is disabled on this daemon |

A purge takes the same retention admission as the reaper and
`POST /history/retain`, so it never deletes under a trim. The library
equivalent is `HistoryHandle::purge(&scope).await`, which returns
`RetainError::Busy` in the same case.

A purge is not atomic. Its row delete commits first; then a canonical-id
cleanup and an incremental vacuum run. If one of those later steps fails, the
scope's rows stay deleted (they are not rolled back), and the 500's `removed`
counts them. `removed` counts the rows removed by the committed DELETE. It is
0 if that DELETE failed or matched no rows, so 0 does not show which step
failed. In the library, `RetainError::Failed`'s `committed.deleted` carries
the same count. When the error says the count is unknown (the blocking task
did not finish), a 0 is not proof that nothing was deleted.

### Runtime trim — `POST /history/retain` (ADR 0116 §4)

Trims local history now, under the policy the daemon started with: the same
phases, pins and ceilings as the periodic retention reaper, within a row
budget and a time budget. It applies policy; it is not a purge. The library
equivalent is `HistoryHandle::retain(RetainOptions)`, which embedders can
call before `serve()` without opening SQLite themselves. Policy changes
still need a restart.

**Auth.** Owner-only, like the policy read: the durable API token in
`Authorization: Bearer …`. Sessions and riders get **403**; a missing or
unknown token, or a token in the query string, gets **401**.

**Body.** At most 1 KiB (larger is **413**). Only two keys; an empty body
means `{}`:

| Key | Range | Default | Meaning |
|---|---|---|---|
| `max_rows` | 1–65536 | 4096 | Most rows to delete, pin-ceiling deletions included |
| `budget_ms` | 1–10000 | 2000 | Work-admission budget: checked before each statement |

Anything else (malformed JSON, a non-object, an unknown key, a wrong type, a
value out of range) is **400**. There is no SQL, path, force flag,
replacement policy or scope selector.

**Results.**

| Status | When |
|---|---|
| 200 | The trim ran. Body below |
| 409 `history_disabled` | History is disabled on this daemon |
| 409 `history_retention_busy` | A reaper pass or another trim holds the store; nothing is queued, try again |
| 500 `history_retention_failed` | SQLite failed. `committed` carries the counts of the batches committed before the failure; they are not rolled back |

```json
{
  "ok": true,
  "state": "more_work",
  "deleted": 4096,
  "deleted_by_phase": {
    "global_age": 4000, "rule_ages": 0, "pin_ceilings": 96,
    "class_budgets": 0, "topic_budgets": 0, "scope_budgets": 0,
    "global_budget": 0
  },
  "pin_ceiling_deleted": 96,
  "elapsed_ms": 412,
  "stopped_by": "row_budget"
}
```

| `state` | Meaning |
|---|---|
| `complete` | This observed pass found no eligible policy work pending. It promises neither a smaller file nor a bound on future writes |
| `more_work` | Work remains: a budget ran out (`stopped_by`: `row_budget`, `time_budget`), the caller went away (`cancelled`), or index reclamation is still pending (`reclamation`) |
| `blocked_by_protected_rows` | No eligible work remains, but pinned (fork-quarantined) or exempt (Replaceable) rows alone keep a configured bound exceeded. Never returned while eligible work remains |

Bounds, as ADR 0116 §4 requires:

- One retention operation per store at a time, shared with the reaper. The
  reaper waits for a trim; a trim never waits for the reaper (it gets the
  409).
- At most 256 rows per transaction, age eviction included. Each batch
  commits on its own; a trim stops only at a committed boundary.
- The time budget is checked before every statement. The one statement
  already running when it runs out may overrun it, so it is not a hard
  response deadline. The trim holds the store while it runs, so writes wait
  for up to the budget plus that statement.
- The whole-database budget keeps part 1's rules: no eviction before the
  full-text index settles (`more_work`, `reclamation` until it does), and the
  forced path only after three unsettled reaper passes. Trims never count as
  such passes.
- Repeated small trims take turns across phases: each starts after the phase
  the previous one stopped in, so a large backlog in one phase cannot starve
  the others.
- Fork-quarantine pins are read fresh for every call; a marker installed
  during a trim applies from the next call.
- Pin-ceiling deletions also count in
  `history_quarantine_pinned_evictions` (`GET /diagnostics/history`).

An older daemon has no such route and answers 404; `x0x history retain`
reports that the operation is unsupported and never falls back to the
database.

### Fork quarantine on the history surface (ADR-0066 §3a)

While this node holds a fork-quarantine marker for a group (see the 409
`fork_quarantined` section under Error handling), the history surface splits in
two: **reads always serve, the purge always refuses.**

**Fork quarantine annotates reads. It does not refuse the scope.** `GET /history`,
`GET /history/message/:msg_id`, `GET /history/search`, `GET /history/scopes`,
`GET /history/stats`, `GET /diagnostics/history` and
`GET /groups/:id/messages` still return rows for a fork-quarantined group, and
they add two envelope fields:

A session bearer outside an active local group seat still receives retained
history content under the existing history authorization rules, but the
group's `fork_quarantined` / `fork_quarantine` envelope annotation and
`fork_quarantined_at_ingest` row label are omitted. This also applies to
cross-scope and node-wide history responses: only markers for groups in which
the session's local agent is active appear. Durable operator and rider views
retain their existing annotation behavior. `GET /groups/:id/messages` likewise
keeps serving signed public messages under its read policy while omitting the
quarantine envelope annotation for a session without an active local seat.

```json
{
  "ok": true,
  "count": 2,
  "records": [
    {"scope": "group:g1", "seen_at_ms": 1788091400000, "fork_quarantined_at_ingest": true}
  ],
  "fork_quarantined": true,
  "fork_quarantine": {
    "clear_with": "POST /groups/:id/quarantine/clear",
    "scopes": [
      {"scope": "group:g1", "revision": 9,
       "observed_at_ms": 1788091300000, "no_anchor": true}
    ]
  }
}
```

- `fork_quarantined` is a flag; `fork_quarantine.scopes` names every
  quarantined group **in view**, each with the marker's `revision`,
  `observed_at_ms` and `no_anchor` — the same fields the 409 body carries.
  It is a list because these surfaces are not single-group: a cross-scope
  search, scope enumeration, `/history/stats` and `/diagnostics/history` can
  each see several at once. For the two node-wide surfaces, "in view" means
  every group this node has quarantined.
- **Both keys are absent when nothing in view is quarantined** — not `false`,
  not `null` — so an existing client's body is byte-identical. No client is
  required to read them.
- `fork_quarantined_at_ingest` on a **row** means that row arrived at or after
  the marker's `observed_at_ms`, i.e. on a contested roster. Ingest is never
  refused (ADR-0066 R3: refusing it would blank the record across exactly the
  incident window), so this tag is what separates the incident from the
  group's earlier traffic. It is derived from the live marker rather than
  stored, so a manual clear drops the label while keeping every row.
  `GET /groups/:id/messages` serves signed messages rather than store rows and
  therefore carries the envelope annotation only.
- Why reads are never refused: the durable record is the operator's only view
  of a fork while it is happening, and refusing it would delete that view at
  the moment it matters most (ADR-0066 Drivers).

**`DELETE /history?scope=group:<ID>` is refused** with the 409
`fork_quarantined` body while the marker is set, and the check runs **before**
any deletion, so the store is left unchanged. A purge destroys the ADR-0023
forensic record irreversibly — the one thing quarantine exists to preserve —
so it fails closed from the first request after the marker installs (ADR-0066
R5: no warn-only window). DM and topic scopes are unaffected; only
`group:<ID>` scopes consult the marker. The remedy is the marker's own: clear
it (`x0x groups quarantine clear <ID>`, adding `--force --reason "…"` for an
ordinary group), then purge.

**Either spelling of the group id works.** History rows are scoped by the
group's **stable** id (what `GET /history/scopes` lists), while a daemon's
roster — and therefore the marker — is keyed by whichever id that daemon
learned the group under; the two can differ. Both the purge gate and every
annotation resolve the direct key first and then by stable id, so the refusal
and the label are the same whichever spelling you use. The refusal's `error`
sentence names the **roster key** (the spelling the roster is filed under), but
since #732 `POST /groups/:id/quarantine/clear` accepts either spelling too, so
either id in the refusal is usable. `/history/stats` + `/diagnostics/history`
list both spellings when they differ.

### Author refusal on stored reads (#1229)

A stored read hides a row when its author is revoked or Blocked at the time of
that read. The store keeps the row. A later read returns the row when that
author is allowed again. A row with no author stays visible.

These reads hide a refused author:

- `GET /history`
- `GET /history/message/:msg_id`
- `GET /history/search`
- `GET /groups/:id/messages`

A direct-message row is also hidden when its originating machine is revoked,
or when the agent–machine binding is revoked.

`GET /history` and `GET /history/search` apply `limit` before this filter. The
page can then contain fewer records than `limit`. `next_before_id` still names
the last stored row of that page, including a hidden row, so the next page
moves forward. `GET /groups/:id/messages` reads at most 500 stored rows, then
applies the same author filter.

`GET /history/scopes`, `GET /history/stats`, and `GET /diagnostics/history` do
not return message bodies. This filter does not change those responses.

WebSocket topic backfill and WebSocket direct backfill check each row before
they insert it on the session queue. They do not check that row again when the
socket writer sends it. A block or a revoke that happens after the row is
queued can still reach the socket.

`GET /direct/events?backfill=N` checks each row before it yields that event. A
block or a revoke that happens between events hides each row that has not been
yielded yet.

## Remote exec

Run a command on **another** agent's machine. Disabled by default; every request is authorized on the **responder** (target) daemon, not the caller. The target runs `argv` only if remote exec is enabled there, the sender is a verified `Accept`-trust contact, and the `(agent_id, machine_id)` pair + exact argv are allow-listed in its exec ACL (`docs/exec.md`). `argv` is never shell-interpreted. A denied request still returns `200` with a non-null `denial_reason` (e.g. `exec_disabled`, `trust_rejected`, `agent_machine_not_in_acl`, `argv_not_allowed`, `cwd_not_allowed`, `shell_metachar_in_argv`) — the refusal is carried in the body, not the HTTP status. A target that cannot verify the sender drops the request without a reply, so the run ends in a timeout instead.

| Method | Endpoint | CLI | Purpose |
|---|---|---|---|
| POST | `/exec/run` | `x0x exec <agent_id> [--timeout <secs>] [--stdin-file <path>] [--cwd <dir>] [--async] -- <argv...>` | Run a command on a peer (`cwd` is recorded on the wire; the remote ACL currently rejects non-empty values) |
| GET | `/exec/run/:request_id` | `x0x exec result <request_id>` | Read the state or result of an async run |
| POST | `/exec/cancel` | `x0x exec cancel <request_id>` | Cancel an in-flight request |
| GET | `/exec/sessions` | `x0x exec sessions` | List pending client + active server sessions |

### Run request body

```json
{
  "agent_id": "8a3f...",
  "argv": ["echo", "hi"],
  "stdin_b64": "aGVsbG8=",
  "timeout_ms": 30000
}
```

`argv` must be non-empty; `stdin_b64` and `timeout_ms` are optional. Any `cwd` is rejected by the v1 ACL. The response carries `code`, `signal`, `duration_ms`, `stdout_b64`, `stderr_b64`, `truncated`, and `denial_reason` (null on success).

### Async runs

Set `"async": true` to start a run and return at once. The daemon answers
`202`:

```json
{"ok":true,"request_id":"<32-hex>","state":"running","result_path":"/exec/run/<32-hex>"}
```

The run belongs to the daemon, not to the HTTP connection: it continues when
the client disconnects. When it ends, the daemon pushes `exec.completed` on
`/events`, `/ws` and `/ws/direct`, to the durable API token only. The event
has ids, exit status and duration. It never has argv, stdout or stderr.

`GET /exec/run/:request_id` reads the run. It needs the durable API token.

| Status | Body |
|---|---|
| `200` | `state: "running"` with `agent_id` and `age_ms` |
| `200` | `state: "completed"` with `agent_id` and every field of a synchronous result. A denied request is `completed` with a `denial_reason` |
| `200` | `state: "failed"` with `agent_id`, `error_kind`, `error` and `duration_ms`: no result came back, for example `transport` |
| `400` | The id is not 32 hex characters |
| `404` | Unknown or expired id, or a synchronous run |

The result is stored before the event is sent, so a client that gets the event
can read the result. After a `resync` with stream `exec` (or `broadcast` on a
WebSocket), or after a reconnect, read each run you still wait for.

Results are in memory only. A daemon restart loses them and stops running
jobs. A result is kept for 1 hour; the daemon keeps at most 256 results and
64 MiB of output, and removes the oldest first. At most 32 async runs can be
active: the next one gets `429`. Without `async`, `POST /exec/run` behaves as
before. A daemon that does not know `async` refuses the field.

### Cancel request body

```json
{"request_id":"<32-hex>","agent_id":"8a3f..."}
```

`agent_id` is optional; when omitted the local pending-session table resolves the target.

## ACL administration

Manage the connect and exec ACL overlays at runtime. Each plane has a
read-only **TOML floor** (`connect-acl.toml`, `exec-acl.toml`) plus an
**API-managed overlay**; these routes edit the overlay only — removing a floor
entry answers `409`. See [docs/connect-acl.md](connect-acl.md) and
[docs/exec.md](exec.md) for entry schemas and evaluation order.

Every ACL route, reads included, requires the durable API token. The auth
middleware refuses session and rider bearers with `403` before the handler
runs, and each handler checks again. An entry with `principal = "owner"` or
`principal = "grant"` also needs an owner identity (user key) on the install;
without one, `add` answers `409`.

`x0x acl connect add` and `x0x acl exec add` take one required positional
`<ENTRY_JSON>` argument: the entry as JSON, given as a literal, `@path`, or
`-` for stdin. Example:
`x0x acl connect add '{"principal":"owner","targets":["127.0.0.1:22"]}'`.
`rm` is an alias of `remove`.

| Method | Endpoint | CLI | Purpose |
|---|---|---|---|
| GET | `/acl/connect` | `x0x acl connect list` | List connect ACL entries (TOML floor + API-managed) and reload status |
| POST | `/acl/connect` | `x0x acl connect add <ENTRY_JSON>` | Add an API-managed connect ACL entry (TOML entry schema as JSON) |
| DELETE | `/acl/connect/:id` | `x0x acl connect rm <id>` | Remove an API-managed connect ACL entry (floor entries: `409`) |
| GET | `/acl/exec` | `x0x acl exec list` | List exec ACL entries (TOML floor + API-managed) and reload status |
| POST | `/acl/exec` | `x0x acl exec add <ENTRY_JSON>` | Add an API-managed exec ACL entry (TOML entry schema as JSON) |
| DELETE | `/acl/exec/:id` | `x0x acl exec rm <id>` | Remove an API-managed exec ACL entry (floor entries: `409`) |
| POST | `/acl/reload` | `x0x acl reload` | Re-read the connect/exec ACL floors and overlays; a rejected file keeps the last good ACL |

## Share grants (ADR-0070 §2)

Owner-signed capability grants that admit a named peer to a gated surface
(e.g. an `Exec` grant counts as trust `Accept` for remote exec when the exec
ACL has a `principal = "grant"` entry — see [docs/exec.md](exec.md)). Every
route requires the durable API token; session and rider bearers receive
a typed `403`.

`POST /grants` body (unknown fields are refused):

```json
{
  "grantee_user": "<64-hex user id>",
  "agents": ["<64-hex agent id>"],
  "caps": ["dm", {"connect": {"ports": [22]}}],
  "ttl_secs": 86400
}
```

- `grantee_user` or `grantee_agent` (64-hex): set exactly one, else `400`.
- `agents` (optional when `all_own_agents: true`, otherwise required and
  non-empty): this owner's agents to share. When combined with
  `all_own_agents: true`, explicit owner-certified agents (such as local
  harness `sub_agent_id`s) are unioned with the resolved own daemons.
- `all_own_agents` (optional boolean, default `false`): automatically include
  this daemon plus every non-revoked own daemon whose `AgentCertificate` is in
  the local discovery cache (excluding `CertMode::Rider` entries; cross-owner
  rider DMs travel through their host daemons). Note: `POST /grants` sets
  `deny_unknown_fields`, so sending `all_own_agents` to an older daemon returns
  `400` rather than being ignored.
- `caps` (required, non-empty): any of `"dm"`, `"exec"`, `"group_invite"`,
  `"call"`, `{"connect":{"ports":[...]}}`,
  `{"data":{"group":"<stable group id>","store":"<name>","access":"ro"|"rw"}}`.
  The `data` capability (issue #1094) names ONE store of ONE group — for
  example the group's `scratch` store — so data can be shared without
  sharing the whole group. This release mints, stores, delivers and
  evaluates it; the remote read/write surface that consumes it is the A4
  sharing-completeness slice and is not yet wired.
- `expiry` (Unix seconds) or `ttl_secs` (seconds from `not_before`): set
  exactly one, else `400`. Grants must expire. The window
  `expiry - not_before` is at most 90 days (7776000 s); a longer grant is
  refused with `400` and nothing is stored (#1350). To keep access going,
  renew the grant (below).
- `not_before` (optional, Unix seconds): default is now. It may be at most
  600 s in the future (clock skew); a later start is refused with `400`.
  Issue a grant when it should start, and renew it to extend it.
- `deliver_to` (optional, 64-hex agent ids): more agents to deliver the grant
  to.
- `include_names` (optional, default `true`): ADR 0079 — carry the owner's
  profile `human_name` and the names of the shared machines (machines with a
  current owner enrollment, a synced `machine_name`, and a granted agent
  announced on them; the issuing daemon's own machine takes its name from
  the local profile and needs no enrollment record) to capable grantees. The daemon signs the names with
  the owner user key and sends the `x0x-sharegrant-v2\0` envelope ONLY to a
  grantee-side recipient whose current verified advert sets ADR 0093 bit 14
  (`share_grant_names_v1`). Shared-agent daemons, `deliver_to` recipients
  that are not one of the grantee's agents, and grantees without the bit
  get the unchanged v1 payload. A `deliver_to` agent that is itself one of
  the grantee's agents is grantee-side, so it gets v2 when it sets bit 14.
  `false` withholds both names (the CLI's `--no-names`), and every
  recipient gets v1. The issuing daemon's own machine is always named from
  the local profile `machine_name`, never from a synced record.

- `supersedes` (optional, 64-hex grant id): the grant that this one renews. It
  must be a grant this install issued to the same grantee and has not revoked,
  else `400` and nothing is issued. It is information only: the named grant is
  not changed and stays valid to its own expiry. `POST /grants/:id/renew` sets
  it for you. An older daemon refuses the unknown field with `400`.

An install with no owner identity (user key) answers `409`.

**Result of the delivery.** `POST /grants` and `POST /grants/:id/renew` answer:

| Status | Meaning |
|---|---|
| `200`, a `delivery` entry with `delivered: true` | That recipient stored the grant. |
| `200`, an entry with `queued: true` | Delivery is still pending: the recipient has not answered. The redelivery outbox keeps trying. A recipient that does not answer holds the response for at most 30 s. |
| `409`, `ok: false` | At least one recipient refused the grant for good. `error` is the code of the first refusal, `detail` is text, and `grant`, `delivery` and the other fields are present as in a `200`. The refusing entry has `refused: "<code>"`, `delivered: false` and `queued: false`, and nothing retries it. |

After a refusal the daemon waits at most 2 s for the other recipients, then
queues them (`queued: true`) and answers. The refused grant is still issued, and
other recipients can hold it: revoke `grant.grant_id` if you do not want it, and
do not repeat the `POST`, because each one issues a new grant.

| Refusal code | Meaning |
|---|---|
| `recipient_store_full` | The recipient holds the maximum number of grants that are still in force (32 for each issuer, 1024 in all). Revoke grants it no longer needs, or wait until some expire. |
| `grant_revoked` | The recipient knows this grant is revoked. |
| `grant_conflict` | The recipient holds a different grant with this id. |
| `grant_invalid` | The grant breaks a grant rule, or its signature does not verify. |
| `supersedes_invalid` | The recipient holds the grant that `supersedes` names, and it has another issuer or grantee. |

Treat a code you do not know as final too. A recipient sends a refusal only to a
sender it accepts (same owner, a `Trusted` contact, a pinned contact on its
pinned machine, or the holder of a `dm` grant). Any other sender, a `Known`
contact included, gets no answer, so its delivery stays `queued: true` as if the
recipient were offline. The same is true for a recipient or an issuer that runs
an older version, and for a recipient with `silent_reject` set.

The `POST /grants` response also includes:

- `user_identity_consented`: boolean indicating whether this daemon currently
  has `include_user_identity` consent enabled.
- `warning` (present only when `grantee_user` is set and
  `user_identity_consented` is `false`): reminds the caller to run
  `x0x announce --include-user --consent` on each of their daemons so peer
  daemons can verify their certificates.
- `skipped_agents` (present when `all_own_agents: true`): list of
  `{"agent_id": "<64-hex>", "reason": "..."}` entries for own roster/local
  candidates excluded from `grant.agents` (e.g. `"certificate_not_in_cache"`,
  `"rider_excluded"`, `"revoked"`, or `"local_agent_not_certified"`).
- `delivery_hint` (optional string, omitted unless a `delivery` entry is queued waiting on `share_grant_v1` / `share_grant_names_v1` capability adverts): plain-English explanation that the grant is active locally and queued for automatic delivery once the peer is online and its signed capability advert arrives (no need to re-run grant).
- `released_count` (optional integer, omitted when `0`): number of queued DM
  requests in `dm_requests.db` released and delivered for senders newly admitted
  by an active `dm` grant covering this daemon (durable owner token only).

Each `delivery` entry in the response reports `envelope`: `"v1"`, `"v2"` or
`"v3"` (which payload that recipient was sent, or queued with — a failed v2
recipient is queued with its signed names, and every outbox retry resends
the same bytes). `"v3"` is a grant with `supersedes`, sent only to a recipient
whose current verified advert sets bit 33 (`share_grant_supersedes_v1`); it
carries the names too when that recipient would get v2. Any other recipient
gets the same grant without the link.

A `delivery` entry with `delivered: false` and `queued: true` gives the hold
reason in `error`. Two reasons mean the daemon did not send the grant yet,
because the recipient has no current verified capability advert (#1158) — this
is normal when the peer is offline or freshly started, and the grant is already
active locally with no need to re-issue:

- `recipient_capability_pending: <bit>`: the daemon asked the recipient for
  its advert and waits for it, for at most one advert period (600 s).
- `recipient_capability_unavailable: <bit>`: no advert arrived in that time.

In both cases the grant stays in the redelivery outbox. The daemon sends it
when the recipient's verified advert arrives, and otherwise checks again on
the outbox backoff. `recipient_upgrade_required: <bit>` is different: the
recipient's current advert lacks the bit, so the recipient must upgrade.
`<bit>` is `share_grant_v1`, `share_grant_names_v1` or `share_grant_supersedes_v1`.

`x0x grant issue` takes one required positional `<GRANT_JSON>` argument: this
body as a literal, `@path`, a bare path, or `-` for stdin, plus the optional
`--no-names` flag.

`x0x grant dm` is the one-step cross-owner DM grant command (grant DM access):

1. Both owners share their 64-hex `user_id` (`x0x agent user-id`).
2. Each owner runs `x0x announce --include-user --consent` on each of their
   daemons (or passes `--announce` on `x0x grant dm` for the local daemon).
3. Each owner runs `x0x grant dm --user <PEER_USER_ID>` (or `--agent <AGENT_ID>`
   for a user-less peer), which sends `POST /grants` with
   `"all_own_agents": true`, `"caps": ["dm"]`, and the 90-day default TTL
   (`7776000` s, overridable via `--ttl-secs`). Pass repeatable
   `--harness <LABEL>` to resolve local harness labels via `GET /owner/harnesses`
   and include their `sub_agent_id`s in `agents` so the grantee's DMs and `@mentions`
   can wake those harnesses.

| Method | Endpoint | CLI | Purpose |
|---|---|---|---|
| GET | `/grants` | `x0x grant list` | List share grants this install's owner issued, with status |
| POST | `/grants` | `x0x grant issue <GRANT_JSON>` / `x0x grant dm (--user <USER_ID> \| --agent <AGENT_ID>) [[--harness <LABEL>]... [--include-harnesses] \| --no-harnesses] [--ttl-secs <N>] [--deliver-to <AGENT_ID>]... [--announce] [--no-names]` | Sign a share grant with the owner key, store it, and deliver it by durable DM (`grant dm` covers all of this owner's certified daemons plus any named local harnesses) |
| DELETE | `/grants/:id` | `x0x grant revoke <id>` | Revoke a share grant (owner key; revocation gossiped on `x0x.revocation.v3` and pushed directly to capable recipients) |
| GET | `/grants/received` | `x0x grant received` | List share grants that name this install as grantee |
| GET | `/grants/data/:agent/:group/:store` | `x0x grant data keys <agent> <group> <store>` | List the keys of a store on a granted agent, read through a received `ShareCap::Data` grant (#1094). `:group` is the stable group id and `:store` the store name, as in the grant. Returns `keys` (`key`, `content_type`, `size`, `updated_at`) and `truncated`. 403 when the granted agent holds no grant that covers the read; 503 when it does not hold the store open; 424 when the agent does not advertise `data_read_v1`; 504 when no reply comes within 15 s. Durable owner token |
| GET | `/grants/data/:agent/:group/:store/:key` | `x0x grant data get <agent> <group> <store> <key>` | Read one value of a store on a granted agent the same way. Returns `key`, `value` (base64), `content_type` and `updated_at`; 404 when the key is not in the store; 413 when the value is over 30 720 bytes, the read limit (a store value can be up to 64 KiB, but a read reply must fit one 48 KiB DM), or its content type is over 128 bytes; other statuses as above |
| PUT | `/grants/data/:agent/:group/:store/:key` | `x0x grant data put <agent> <group> <store> <key> <value> [--content-type T]` | Set one value of a store on a granted agent through a received `rw` `ShareCap::Data` grant (#1094 D2). Body: `value` (base64), optional `content_type` (default `application/octet-stream`). The granted agent applies it as its own write to the store. Returns `published` (`false`: saved on the granted agent, not yet published). 403 when its grant is not `rw` for that store; 409 when the store or group refuses the write (`error` names a fixed reason: `store_policy`, `immutable_key`, `waiting_for_eligible_admin_revocation`, `group_admin_revoked` or `refused`); 413 when the value is over 28 416 bytes, the write limit (a write must fit one 48 KiB DM), or the content type is over 128 bytes, and nothing is sent; 424 when the agent does not advertise `data_write_v1`; 503 when it does not hold the store open; 504 when no reply comes within 15 s. Durable owner token |
| DELETE | `/grants/data/:agent/:group/:store/:key` | `x0x grant data rm <agent> <group> <store> <key>` | Remove one key of a store on a granted agent the same way; statuses as for `PUT` |
| POST | `/grants/:id/renew` | `x0x grant renew <id> [--ttl-secs N] [--deliver-to <agent>]... [--no-names]` | Renew an issued share grant: sign a new grant with the same grantee, agents and caps, valid from now (at most 90 days), that names the old one in `supersedes`, and deliver it. The old grant stays valid to its own expiry |

**`ShareCap::Data` invalidation push (`grant.data_changed`).** Reading or writing `/grants/data/:agent/:group/:store[/:key]` also asks the granted agent for a watch on the store. The response carries `"watch_registered": true` when that agent will push changes, and `false` when it has no room (64 watchers per store, 256 stores), when it cannot save the watch to disk (a new watch, or one from a new machine, is then not kept), when another request of the same grantee ended or moved the watch meanwhile, or when this daemon did not ask, because it would not accept the notices (see below); the field is absent when the agent runs a version before v0.67, or did not grant the request. While the watch holds, each change to the store on the granted agent (`put`, `delete`, quota eviction, or a merged peer update, including this grantee's own writes) pushes a notice with only `grant_id`, `group_id`, `store_id` and `revision`. Changes within 200 ms are merged, with at most one push per store per second. `revision` increases but is not consecutive, and stays increasing over restarts of the granted agent. It restarts lower only if the granted agent loses its watch file or gets an older copy back.

A watch lasts until the grant expires or is revoked, or the grantee is blocked or revoked. The granted agent keeps watches on disk (`<data_dir>/data-watches.json`): after a restart it sends each watcher a notice, because the store may have changed. A notice that is not acknowledged is kept for that grantee and sent when the grantee is next seen (a request, a capability advert, a connection or presence); changes until then only raise its `revision`. A failed send to a grantee that is not known to have gone offline is also tried again after 1, 2, 4, 8, 16 and 32 seconds, and after that only when the store changes, at most once in 32 seconds. A notice that the granted agent cannot decide on yet (its grant evaluation is busy), or whose revision it cannot save, stays queued and is tried again after the 1-second store interval, then at intervals that double up to 32 seconds, or with the next change. A grantee daemon that has no room for a notice does not acknowledge it, so it is sent again in the same way as to a grantee that was offline. At most 16 watchers are sent to at once, of which at most 12 are watchers that may be offline, so these do not delay the others.

The grantee daemon checks that the sender is in `grant.agents` of an active, unrevoked grant to this install for `(group_id, store_id)`, and that the sender is a `Known` or `Trusted` contact or the grant is signed by this install's own owner. Anyone can deliver a self-signed grant, so a grant from a stranger is not enough: add the granted agent as a contact, then read the store again to start the watch. Notices for one store and grant that arrive less than 1 second apart are merged, and the newest is kept. A notice with a lower `revision` than the last one is emitted when the granted agent has confirmed the watch since then (`watch_registered: true`); otherwise it causes a `resync`, once per `revision`. The daemon then emits `grant.data_changed` (`{grant_id, agent_id, group_id, store_id, revision, received_at}`) on `GET /events` and `GET /ws` (durable owner token only) and to `[[notify.webhook]]` sinks with the event `"grant.data_changed"` or `"grant"`. Riders do not get it, because `/grants/data/*` is closed to rider tokens. `?backfill=N` on `/events` or `/ws` replays retained active invalidations before `live`; `subscribe` with `backfill` on `/ws` and `/ws/direct?backfill=N` do not. The newest change of each store and grant is retained, for at most 256 of them per granted agent and 2048 in all. A granted agent over 256 loses its own oldest one; over 2048, the agent with the most loses its oldest. On `resync` for `grant.data_changed`, re-read every granted store you show. Retained invalidations are kept in memory only: after this daemon restarts, `?backfill` is empty and no `resync` is sent, so re-read every granted store you show when you reconnect to a restarted daemon.

A webhook sink gets a `resync` for `grant.data_changed` as an item with `kind: "resync"` and `topic: "grant.data_changed"`. A busy store can use up the default `max_per_hour = 6` within seconds, so raise the limit for a sink that follows granted stores.

**DM grants, `--harness`, and outbound access.** Passing `--harness <LABEL>` to `x0x grant dm` resolves the local harness's `sub_agent_id` and includes it in the grant so the grantee can DM and wake that harness (when the harness profile has a verified text-only mode and foreign wake enabled; today `claude`, `pi`, and `omp` after its owner opts in, with more profiles coming via the generic harness adapter; custom and spec-less profiles fail closed). One grant covers outbound too: an active, unrevoked received `dm` grant authorizes the grantee's riders to send outbound DMs (`POST /rider/dm/send` / `x0x harness dm`) to a covered daemon (and its non-blocked, non-revoked riders) when the verified grantor is a `Known` or `Trusted` contact on the grantee's daemon (outbound checks daemon membership in `grant.agents`; per-harness scoping is enforced on inbound wake). Blocked contacts, revoked agents or machines, and `revocation_resync_required` still fail closed. A received `dm` grant does not promote inbound DMs on the grantee's daemon: on a one-way grant from a `Known` grantor, the grantor's automatic reply queues in `dm_requests` unless the grantee also marks the grantor `Trusted` or issues a `dm` grant back. Issuing a `dm` grant releases queued DM requests from the newly admitted sender; released harness DMs wake the harness only if authorized and both initial receipt (`sent_at_ms`) and release (`seen_at_ms`) times are within 15 minutes.

**Lifetime and renewal (#1350).** A share grant lasts at most 90 days
(`expiry - not_before` ≤ 7776000 s). The daemon refuses a longer grant when
it signs one (`POST /grants` answers `400`) and when it receives one: a
longer grant from an older peer is not stored and its DM is not ACKed. A
grant stored before this rule keeps loading and runs to its own expiry.
A daemon also refuses a grant whose `not_before` is more than 600 s ahead of
its own clock, so a chain of pre-signed future grants cannot extend access
past 90 days; each renewal must be signed when it is due.

`POST /grants/:id/renew` takes an optional body (an empty body takes every
default; unknown fields are refused):

```json
{ "ttl_secs": 7776000, "deliver_to": ["<64-hex agent id>"], "include_names": true }
```

- `ttl_secs` (optional): the renewal's lifetime from now, 1 to 7776000;
  default 7776000 (90 days). Out of range is `400`.
- `deliver_to`, `include_names`: as for `POST /grants`.

The renewal is a NEW grant (new `grant_id`) with the same grantee, agents
and caps, valid from now. The response is the `POST /grants` response plus
`renews` (the old grant id). The renewal also carries `supersedes` (the same
id): it is in the grant object here, in `GET /grants`, and in
`GET /grants/received` on a grantee that took the link. The field is absent on
a grant that renews nothing, or that came from an older issuer. The old grant
is not changed and stays valid to its own expiry, so a renewal that is
delivered before that expiry leaves the grantee no gap. An older peer gets the
renewal as an ordinary grant, without the link. Statuses as for `POST /grants`,
and also `404` when this install did not issue the grant; `400` when the
grant is revoked. A renewal after the old expiry also works, but the grantee
has no grant between the two windows. Revoking access after a renewal needs
`DELETE` of each grant that is still active.

**Direct revocation push (#1003).** A successful `DELETE /grants/:id` also
pushes the one signed revocation record, as a typed DM
(`x0x-grant-revocation-push-v1`), to each recipient of the revoked grant
whose current verified capability advert sets `grant_revocation_push_v1`.
The push is best-effort and has no ACK; gossip stays the backstop. The
response carries a `push` object with `recipients`, `scheduled`,
`skipped_not_capable` and `skipped_bound` — what was scheduled at revoke
time, not what arrived. A recipient of UNKNOWN capability also counts as
`scheduled`: the push waits for one targeted advert refresh and is skipped
later if no advert with the bit arrives. At most 256 of the 1,024 pending
pushes may wait like this; over either bound a push counts as
`skipped_bound`. When this install does not hold
the issued grant, the DELETE still revokes by id (gossip-only) and `push`
is all zeros — the recipients are unknown here. A `503` DELETE schedules
no push; the retry does.

## Upgrade

| Method | Endpoint | CLI | Purpose |
|---|---|---|---|
| GET | `/upgrade` | — (CLI does not call this) | Daemon-side check for updates (release manifests over the `x0x/release` gossip topic; GitHub first-discovery fallback). Read-only: a check that finds a newer release announces nothing and never leads to an install on this node (#1169, Engineer ruling 3 Nov 2026 17:40 GMT) |
| POST | `/upgrade/apply` | `x0x upgrade --apply` | Daemon applies the latest verified release manifest with transactional restart; the observed release is announced on `x0x/release` before the apply work (#1169) |
| POST | `/upgrade/announce` | `x0x upgrade --announce` | Authenticated (durable owner). Fetches the latest release manifest, checks its ML-DSA-65 signature and timestamp, and publishes it on `x0x/release` (#1169). Optional JSON body `{manifest_b64, signature_b64}` (both or neither; CLI `--manifest-file`, `--signature-file`): base64 of the release's `release-manifest.json` and `.sig`, checked the same way, with no GitHub request; a half body or bad base64 is `400` `invalid_request`, a body manifest that fails the checks is `400` `verification_failed`. Needs no signing key. This node installs only through its normal staggered gossip path, as if a peer had announced the release. `200` with `result` `announced`, `already_announced` (this node announced, or published the same bytes, within 300 s; a recent announce answers before any GitHub request) or `nothing_newer` (this node runs a newer version than the latest release); `502` with `fetch_failed`, `verification_failed` or `publish_failed`. Every body has `current_version`, and `version` once a manifest was verified |
| POST | `/upgrade/clear-hold?version=<v>` | `x0x upgrade --clear-hold <v>` | Authenticated, recorded local clear of this install's failed-release probe hold for exactly `<v>` (D190, #1376). `200` `{cleared:true, version, cause, transaction_id}` after a durable receipt (`<daemon>.upgrade-probe.json.cleared`) and removal of the hold; `404` when no failed-release hold exists for `<v>`; `409` for recovery-failed or an unresolved probe record (never cleared locally) or while another upgrade runs; `400` for a missing or non-semver version; `501` off Unix. A newer release clears such a hold by itself |
| GET | `/diagnostics/upgrade` | `x0x diagnostics upgrade` | Local version + update policy + version/policy digest for the M1 census (#1383), plus release channel, latest version seen on `x0x/release`, last release check, pending update, and the on-disk upgrade plan, last attempt, backups and holds (#1381); no update check runs, nothing is announced |

**Version/policy digest (#1383).** `GET /diagnostics/upgrade` reports the
daemon's `current_version`, the full `update_policy` object
(`enabled`, `rollout_window_minutes`, `stop_on_upgrade`,
`fallback_check_interval_minutes`, `repo`, `include_prereleases`,
`gossip_updates`), and `version_policy_digest` — SHA-256 (lower-case hex) of
the `digest_input` string, which is returned verbatim:

```
x0x-version-policy-digest-v1|current_version=<version>|enabled=<bool>|rollout_window_minutes=<u64>|stop_on_upgrade=<bool>|fallback_check_interval_minutes=<u64>|repo=<owner/repo>|include_prereleases=<bool>|gossip_updates=<bool>
```

Field order is frozen with the `x0x-version-policy-digest-v1` tag; any change
bumps the tag. This surface is local only by David's 20 Oct 2026 #1383
ruling: no capability bit, no new field in signed machine announcements.
Remote machines' digests reach an owner only through a later approved
announcement change; until then the owner-side census is
`GET /owner/machines` (see [Device sync](#device-sync-adr-0041-tier-1)).

**Release observations (#1381).** The same response reports what this
daemon has learned about releases since it started. The values are held in
memory and reset on restart; nothing is sent on the wire.

| Field | Value |
|---|---|
| `channel` | `"stable"`, or `"prerelease"` when `include_prereleases` is set |
| `latest_release_topic_version` | `{version, seen_at_unix}` for the highest verified release newer than this binary received on `x0x/release`, or `null` |
| `last_check` | `{source, at_unix, outcome, version}` for the last release check, or `null`. `source` is `startup`, `fallback_poll` or `api` (a `GET /upgrade` not answered from its cache); `outcome` is `update_available` (with `version`), `up_to_date` or `failed` |
| `pending_update` | `{version, state, source}` or `null`. While the background apply owner holds a release, `source` is `background_owner` and `state` is `queued`, `applying`, `backoff` (failed less than 30 minutes ago) or `failed`. Otherwise the newest observed version newer than this binary, with `state` `observed` and `source` `release_topic`, `startup`, `fallback_poll` or `api` |

`x0x doctor` reads `pending_update` for its upgrade line.

**Upgrade records (#1381).** The same response reads the safe-apply records
on disk. It reads fixed file names only: it never follows a path written in a
record, never changes a record, and never returns participant arguments,
environment or free-text causes.

| Field | Value |
|---|---|
| `plan` | `null` when no record exists. `{record: "journal", transaction_id, phase, previous_version, candidate_version, participants, cause, boot_attempt}` for an M2 journal (`participants` is a count; `cause` is `failed`, `interrupted` or `null`). `{record: "refused"}` for an unreadable record, `{record: "legacy_handoff"}` or `{record: "handoff", boot_attempt}` for a handoff without a journal |
| `last_attempt` | `{version, transaction_id, attempt, phase, cause, retry_remaining_ms}` from the install's pre-swap probe record, or `null`. `phase` is `running`, `passed`, `interrupted_wait`, `failed_hold` or `recovery_failed` |
| `holds` | Entries `{version, kind, cause, clearable}`. `kind` is `failed_release` (see `x0x upgrade --clear-hold`), `recovery_failed` (never clearable) or `unresolved_probe_record` (no local clear can run: an unresolved `.pending` terminalization marker beside the probe record, or a probe record barrier failure latched in this daemon process; never clearable, `cause` is `null`). `clearable` is `true` only when `x0x upgrade --clear-hold` would clear the hold: a `.pending` marker or a probe barrier failure in this daemon process makes every hold not clearable |
| `last_hold_clear` | `{version, cause, cleared_at_unix}` from the most recent local clear receipt, or `null` |
| `backups` | Backup files beside the daemon and its sibling CLI: `{artifact, name, size_bytes, modified_unix}`, `artifact` `daemon` or `cli`, at most 32. Names are `<binary>.backup` (legacy) or `<binary>.backup-<version>-<transaction>` (pair apply) |
| `launcher_gate` | (#2012) The prepare producer's last gate decision in this daemon process: `{open, reason, plan_anchor}`, or `null` before the first `x0xd` apply since the daemon started. `open` is `false` in this release on every host (the launcher is dormant); `reason` says why, and `plan_anchor` is the anchor path the unit names, or `null`. `x0x doctor` copies it into its upgrade check's evidence |
| `companion_failure` | (#2012) `null`, `{"record": "unreadable"}` for a record that cannot be read (it holds no release), or `{version, detail, failures, last_unix, pair_mixed}` from `<data_root>/upgrade-companion-failure.json` when the last apply of a release newer than the running one failed on the sibling `x0x`. That release is not applied again, by any apply including `POST /upgrade/apply`, before `last_unix` plus 30 minutes doubled per further failure (at most 24 hours); removing the file allows a retry at once; a successful apply removes it. `x0x doctor` warns on it with the path and the remedy |
| `records_error` | `null`, or fixed text naming a record that could not be read (`install path unavailable`, `probe record unreadable`, `probe terminalization record unreadable`, `hold clear receipt unreadable`, `journal record unreadable`, `handoff record unreadable`, `boot record unreadable`); several are joined with `; ` |

Probe records and holds exist only on Unix installs. On Windows the fields are
all present: `last_attempt` and `last_hold_clear` are `null` and `holds` is
`[]`; `plan`, `backups` and `records_error` are read as on Unix.

**Minimum supported version and support window (#1384, D35).** The same
response carries `minimum_supported_version` and `support_window`. Both ship
as explicit `null` — by David's 20 Oct 2026 ruling the fields exist now and
the VALUES are set by David later; `null` is the published state ("no fleet
minimum published yet"), not a missing field. They are not part of the
digest preimage: they are centrally published fleet policy, not per-machine
policy, so they add nothing to a machine-to-machine census comparison. When
David sets them, the change is a value substitution here and in the daemon —
no wire or code-shape change.

**The serving daemon owns installation.** `x0x upgrade --apply` sends an
authenticated `POST /upgrade/apply` through the normal daemon client, using
the selected `--name` or `--api` and its bearer token. It does not install
from the CLI process. Apply fails if no daemon is available.

On Unix, apply waits for the durable staging receipt without holding the
apply mutex or install lock. The optional query `now=true`, sent by
`x0x upgrade --apply --now`, skips only the staging delay. It retains release
eligibility, fleet receipt checks, durable holds, probe retry waits and
transaction checks. It does not reset or discard a receipt. The query
defaults to `false` and requires the same durable owner token as ordinary
apply. `--now` requires `--apply` and conflicts with `--check`.

The CLI bounds connection setup to 30 seconds but sets no total timeout for
these apply requests. A staging wait can exceed an hour. Other CLI requests
retain their normal timeout.

The GUI **Apply update** control sends ordinary `POST /upgrade/apply` with
no `now` query. While that request is pending, the page says the request can
wait for the rollout window before it installs and that this may take over
an hour. That text gives no phase, progress percentage, or ETA. The control
stays disabled until the response, including when the home view redraws the
banner from its cached upgrade status.

Bare `x0x upgrade` and `x0x upgrade --force` stay read-only and refuse
installation. `x0x upgrade --check` prints this CLI version and calls local
`GET /health` on the daemon selected by `--api` or `--name` (the default
instance when neither is set). A CLI that is older than that running daemon
and does not sit beside its executable is reported as not upgraded, with a
command that installs only the CLI. When that executable cannot be read, the
check says that it cannot tell. `--check` takes precedence over `--apply`;
`--check --force` fetches the current manifest and reports an update only
when that release is strictly newer.
`--force` does not bypass any daemon apply check. `x0xd --check-updates` also
reports only and does not install binaries or SKILL.md. See
[docs/upgrade-system.md](upgrade-system.md).

**#451 caveat:** never downgrade an owned install to v0.40.x — the old
binary cannot read the `owner_certified` policy variant and crash-loops; the
upgrade helper auto-respawns the previous binary on a failed health check.

## WebSocket and GUI

### WebSocket endpoints

| Method | Endpoint | CLI | Purpose |
|---|---|---|---|
| GET | `/ws` | — | General-purpose WebSocket session |
| GET | `/ws/direct` | — | WebSocket session that auto-receives direct messages |
| GET | `/ws/webrtc` | `x0x ws webrtc <PEER> [--type data]` | Owner-only raw binary `WebRtcV1` data lane to one peer (no call; not WebRTC signalling) |
| GET | `/ws/sessions` | `x0x ws sessions` | Inspect active WebSocket sessions |

#### Raw binary data lane (`GET /ws/webrtc`)

**This is not WebRTC signalling:** there is no SDP, ICE, or browser integration.
`GET /ws/webrtc?peer=<agent_id>[&type=data]` bridges opaque binary frames
directly to and from one remote peer over the existing `WebRtcV1` `data` lane
(`0x24`, `u32-BE length ‖ payload`), without a call. Audio, video, screen, and
RTCP stay behind an accepted call on `GET /calls/:id/media`.

- **Parameters:** `peer` is required (64 hex digits, a remote agent ID — never
  this agent). `type` is optional and defaults to `data`; `data` is the only
  accepted value (`audio`, `video`, `screen`, and `rtcp` return `400`).
- **Authentication:** send the durable owner API token in `Authorization: Bearer`.
  Session and rider tokens get `403`. `?token=` never authenticates (`401`
  alone; ignored if a valid Bearer header is also present). If `Origin` is
  present, it must be a literal loopback IP (`http://127.0.0.1:<port>` or
  `[::1]`); foreign or `null` origins get `403 origin_not_allowed`.
- **Methods:** `OPTIONS` runs CORS preflight; `HEAD` enters the handler and
  returns `403`/`400`/`405`/`501` with an empty body; other methods get `405`
  with an `Allow` header (`401` first if unauthenticated, `403` for riders).
- **Frames:** binary only, 1 byte to 1 MiB (1,048,576 bytes). One WebSocket
  message is one lane frame with no added header. Empty binary closes `1007`,
  text closes `1003`, and messages over 1 MiB close `1002`.
- **Delivery contract:**
  - The daemon never drops a frame to make room. When a queue is full it stops
    reading and lets TCP / QUIC slow the sender down.
  - Frames are in order while one peer stream lives. When a stream is replaced,
    frames can **repeat, arrive out of order, or be lost**. At most the last
    256 frames or 256 KiB are replayed (or one larger frame).
  - There is no delivery receipt. Applications that need exact delivery must
    number and acknowledge their own frames.
  - Frames sent before the peer attaches can be lost with no error. Each side
    must **repeat** a small hello (for example every second) until the other
    side answers, and send bulk data only after that.
  - After a reconnect, a client can receive replayed frames from the previous
    session.
  - **Client close:** the daemon stops peer-to-client delivery (discarding
    unwritten inbound frames) and drains client frames it already read for at
    most 30 s, then releases the lane and permit and echoes the client's Close
    code. Frames still unsent when the 30 s cap expires are lost. Close is not a
    delivery receipt: wait for peer acknowledgement before closing if delivery
    matters. Bad client messages (`1002`, `1003`, `1007`) follow the same drain
    rule, so the close code can arrive up to 30 s later.
  - **Daemon close** (`1001`, `1008`, `1011`, `1013`): ends at once (including
    any active drain), discarding up to 3 client frames and any queued peer
    frames.
  - **Slow consumers:** a WebSocket write taking 3 s closes `1013` before the
    peer's 5 s stream-replacement bound triggers silent loss. A client that
    keeps reading continuously below ~32 KB/s behind a full queue can still
    lose frames silently.
- **Sessions, limits, and interactions:** one session per peer machine (`409
  media_busy`), 16 concurrent sessions per daemon (`429 session_limit`), no idle
  timeout. Worst-case memory across 16 sessions is about 224 MiB (up to 464 MiB
  with hostile trusted peers). Sessions are not listed in `GET /ws/sessions` and
  payloads never enter DM history. The route shares `StreamType::Data` (`0x24`)
  with `GET /calls/:id/media?type=data`: a second attach in either order gets
  `409 media_busy`, and a call's `type=data` socket on one peer connects to a
  `/ws/webrtc` session on the other (the call side still drops oldest frames
  when full).
- **Client advice:**
  - WebSocket pings wait behind unread data while the peer is slow; use a long
    ping timeout or none.
  - Because the daemon drains buffered frames for up to 30 s on client Close, a
    client that sends Close may wait up to 30 s for the echoed Close reply; set
    your WebSocket library's close-handshake timeout accordingly.
  - After a daemon restart, a trusted peer can be admitted via stored evidence
    before its network announcement arrives; sends retry until it announces or
    close with `1013`.
  - After a clean close received by the client, the lane and permit are already
    free and an immediate reconnect succeeds. After an abrupt disconnect, a
    quick reconnect can get `409 media_busy` briefly; retry.

| Status | `reason` | Meaning |
|---|---|---|
| 101 | — | Upgraded; the local lane is reserved (does not prove the peer is attached or reachable) |
| 400 | — | Missing or invalid `peer`, `peer` is this agent, `type` is not `data`, or invalid upgrade headers |
| 401 | — | No valid bearer token (middleware) |
| 403 | — | Session or rider token |
| 403 | `origin_not_allowed` | `Origin` is not a literal loopback IP |
| 403 | `revoked`, `not_verified`, `untrusted`, `not_in_connect_acl` | Peer fails the media gates |
| 405 | — | Unsupported HTTP method (with `Allow` header; `HEAD` enters the handler) |
| 409 | `media_busy` | Data lane with this peer machine is already held (by `/ws/webrtc`, a call `type=data`, or a co-resident agent) |
| 426 | — | Connection cannot be upgraded |
| 429 | `session_limit` | 16 concurrent `/ws/webrtc` sessions are already open |
| 501 | `voice_not_built` | Daemon built without the `voice` feature |
| 503 | — | Lane setup failed, or daemon is shutting down |

| Bound | Value | Result |
|---|---|---|
| Client to peer, no furthest-offset progress | 30 s | `1013` "peer not reachable" |
| Client to peer, one frame in total | 11 min | `1013` "peer not reachable" |
| Client to peer, drain after client close or write error | 30 s | Remaining frames lost |
| Peer to client, one WebSocket write | 3 s | `1013` "slow consumer" |
| Sessions | 1 per peer machine; 16 per daemon | `409 media_busy`; `429 session_limit` |

| Close code | Meaning |
|---|---|
| 1001 | Daemon shutting down |
| 1002 | Message unreadable or larger than 1 MiB |
| 1003 | Message was not binary |
| 1007 | Binary frame was empty |
| 1008 | Peer no longer passes the media gates (checked on revocation and every second) |
| 1011 | Media link closed |
| 1013 | Peer not reachable (outbound stall/ceiling) or slow consumer (client write bound) |

CLI helper: `x0x ws webrtc <PEER> [--type data]` prints the URL without opening
a socket or printing the API token (`https://` becomes `wss://`):

```text
WebSocket URL: ws://<host>/ws/webrtc?peer=<PEER>&type=data
Authorization: Bearer <api-token>
```

```json
{"ok":true,"url":"ws://<host>/ws/webrtc?peer=<PEER>&type=data","protocol":"ws"}
```

`/ws` and `/ws/direct` accept the durable API token or a session token. A
rider bearer token gets `403` before the upgrade, with
`{"error":"rider tokens are denied on this route (ADR-0039 deny-by-default)"}`.
The auth middleware refuses it, and both handlers refuse it again. A rider
token in `?token=` gets `401`, because that parameter accepts session tokens
only.

### WebSocket protocol

Client → server:

```json
{"type":"ping"}
{"type":"subscribe","topics":["topic-a","topic-b"]}
{"type":"subscribe","topics":["topic-a"],"backfill":{"limit":50}}
{"type":"subscribe","topics":["topic-a"],"publishers":"anyone"}
{"type":"unsubscribe","topics":["topic-a"]}
{"type":"publish","topic":"topic-a","payload":"aGVsbG8="}
{"type":"send_direct","agent_id":"hex64...","payload":"aGVsbG8="}
```

> **`send_direct` over WebSocket is an internal-tier surface** (ADR 0030 §4).
> It carries none of the product fields `POST /direct/send` accepts — no
> `require_durable_app_ack`, no `logical_id` — and keeps v1 receipt semantics:
> the frame is accepted for delivery, with no durable-commit guarantee and no
> idempotency key. It shares its send configuration with the daemon's own
> control-plane traffic (welcome blobs, TreeKEM plumbing, group metadata),
> which must not inherit strict gating: those messages deliberately race
> connection establishment and would livelock under it.
>
> Product code that needs a durable receipt or at-least-once retry identity
> should use `POST /direct/send`, not this frame. This surface will be
> reclassified only if it grows the product fields.

Server → client (complete outbound frame set):

```json
{"type":"connected","session_id":"uuid","agent_id":"hex64..."}
{"type":"message","topic":"topic-a","payload":"aGVsbG8=","origin":"hex64...","received_at":1798645440123,"received_at_utc":"2026-12-30T15:44:00.123Z","transport_msg_id":"hex64..."}
{"type":"direct_message","sender":"hex64...","machine_id":"hex64...","payload":"aGVsbG8=","content_type":"chat","received_at":1798645440123,"received_at_utc":"2026-12-30T15:44:00.123Z","verified":true,"trust_decision":"Accept"}
{"type":"live","topic":"topic-a"}
{"type":"subscribed","topics":["topic-a","topic-b"]}
{"type":"unsubscribed","topics":["topic-a"]}
{"type":"mention","topic":"…","group_id":"…","msg_id":"…","author_agent_id":"hex64...","reason":"mention","mentions":["hex64..."],"timestamp":1788091402064,"timestamp_utc":"2026-08-30T12:03:22.064Z"}
{"type":"system.health_verdict","data":{...}}
{"type":"system.upgrade_state","data":{...}}
{"type":"a2a.stream","data":{...}}
{"type":"a2a.stream_end","data":{...}}
{"type":"a2a.push","data":{...}}
{"type":"system.report_received","data":{...}}
{"type":"system.network_resume","data":{...}}
{"type":"direct_send.expired","data":{...}}
{"type":"direct_send.delivered","data":{...}}
{"type":"call.incoming","call":{...}}
{"type":"call.state","call":{...}}
{"type":"gui.show","view":"...","banner":"...","agent_id":"hex64...","machine_id":"hex64...","rider":false,"request_id":"..."}
{"type":"direct.request","data":{...}}
{"type":"group.join_request","data":{...}}
{"type":"grant.data_changed","data":{...}}
{"type":"resync","stream":"direct.request"}
{"type":"resync","stream":"group.join_request"}
{"type":"resync","stream":"grant.data_changed"}
{"type":"resync","stream":"direct_send"}
{"type":"resync","stream":"a2a"}
{"type":"resync","stream":"broadcast"}
{"type":"resync","stream":"topic","topic":"topic-a"}
{"type":"kv:changed","data":{...}}
{"type":"pong"}
{"type":"error","message":"..."}
```

`kv:changed` stands for every forwarded broadcast event. They all have the
`{"type","data"}` shape; see
[Forwarded broadcast events](#forwarded-broadcast-events).

### Outbound event reference

| `type` | Fields | Emitted when |
|---|---|---|
| `connected` | `session_id`, `agent_id` | Session registered (`/ws` and `/ws/direct`) |
| `message` | `topic`, `payload` (base64), `origin?`, `received_at`, `received_at_utc`, `transport_msg_id?` | Gossip arrives on a subscribed topic (local arrival `received_at` ms + `received_at_utc`, or stored `seen_at_ms` on history backfill; `received_at_utc` is `null` if a stored backfill timestamp is negative or year > 9999). Home/delegation group traffic arrives here as opaque base64 — decode `GroupPublicMessage` payloads yourself. `transport_msg_id` is the validated legacy v2 gossip `MessageHeader.msg_id` (64 lowercase hex) when x0x bound that id to this delivery. The key is absent when the metadata is absent. A key-cache v3 frame does not supply it: x0x cannot check that header, so a live frame between 0.47.x or 0.48.0 peers usually omits the key. It is not `HistoryRecord.msg_id` and not the ADR 0029 application `msg_id` |
| `direct_message` | `sender`, `machine_id`, `payload`, `content_type`, `received_at`, `received_at_utc`, `verified`, `trust_decision?`, `observed_origin?`, `direction?`, `request_id?`, `msg_id?` | DM arrives (`/ws/direct` only; protocol frames omitted unless `?include_protocol=true` with the durable owner token; `?backfill=N` requests best-effort history rows first and includes `direction` (`"inbound"` \| `"outbound"`), omitted on live frames; `received_at_utc` is `null` if a stored backfill `seen_at_ms` is negative or year > 9999; `request_id` is 32 hex and `msg_id` is 64 hex when available, omitted otherwise) |
| `direct.typing` | `sender`, `machine_id`, `active`, `received_at_ms`, `received_at_utc` | A [typing indicator](#typing-indicators-2879) arrives (`/ws/direct?include_typing=true` only; dropped without a `resync` when the queue is full) |
| `direct.request` | `data` (`DmRequestSummary`, including `received_at_ms` and `received_at_utc`) | Pending DM request stored in `dm_requests.db` (owner-only `/ws` and `/ws/direct`; `/ws/direct?backfill=N` also replays up to `N` pending requests before `live` and deduplicates live overlaps) |
| `group.join_request` | `data` (`request_id`, `group_id`, `group_name`, `requester_agent_id`, `requester_user_id`, `requested_role`, `message`, `created_at`, `status`) | Pending join request for an administered group (`/ws` and `/ws/direct`; `subscribe` with `backfill` also replays pending join requests for that group's topic before `live`). Home and `OwnerCertified` group requests are visible only to the durable owner token |
| `grant.data_changed` | `data` (`grant_id`, `agent_id`, `group_id`, `store_id`, `revision`, `received_at`, `received_at_utc`) | Verified invalidation notice for an active received `ShareCap::Data` grant (`/ws` and `/ws/direct`, durable owner token only; `/ws?backfill=N` replays retained active invalidations before `live` and deduplicates live overlaps) |
| `resync` | `stream` (`"direct.request"` \| `"group.join_request"` \| `"direct_send"` \| `"grant.data_changed"` \| `"broadcast"` \| `"a2a"` \| `"direct_message"` \| `"identity.revoked"` \| `"topic"`), `topic?` (only with `"topic"`) | Frames were lost: an upstream broadcast receiver lagged, frames of a subscribed topic were dropped, or a `direct.request`, `group.join_request`, `group.join_request.*`, `grant.data_changed`, `direct_send.delivered`, `file:request` or `group.secure_message` frame was dropped under back-pressure, or this daemon dropped or could not yet verify inbound `grant.data_changed` notices. Coalesced to one pending `resync` per stream (for `"topic"`, per topic) and sent once the writer has capacity, except `a2a`, which is queued on each lag ahead of the replayed `a2a.push` frames. A lagged daemon broadcast receiver sends every stream (`"grant.data_changed"` and `"a2a"` with the durable owner token only; on `/ws/direct`, `"a2a"` also needs `?include_protocol=true`); there `"direct.request"` covers a lost `direct.request.accepted` / `direct.request.dropped`. Reconcile via `GET /direct/requests`, `GET /groups/:id/requests`, `GET /direct/receipts/:logical_id`, `/grants/data/:agent/:group/:store`, or `?backfill=N`. See [What to re-read on `resync`](#what-to-re-read-on-resync) |
| `live` | `topic` (`"direct"` on `/ws/direct?backfill=N`, `"events"` on `/ws?backfill=N`) | A requested best-effort backfill attempt has transitioned to live frames (ADR-0023); this does not confirm that history existed, its query succeeded, or every replay row reached the client |
| `subscribed` / `unsubscribed` | `topics[]` | After the corresponding client command |
| `mention` | `topic`, `group_id`, `msg_id`, `author_agent_id`, `reason` (`"mention"` \| `"delegation"`), `mentions[]` (omitted when empty), `timestamp`, `timestamp_utc?` | An ingested, validated group message names the local agent (ADR-0040). `timestamp_utc` is the sender's claimed `timestamp` converted to RFC 3339 UTC ms (not verified, not local receive time; omitted when `timestamp == 0` or year > 9999). **Emitted only on the group's shared topic channel — the session must be subscribed to the group's topic; an unsubscribed `/ws` session gets nothing (routing still happens daemon-side).** A delegation carrier directed at the local agent produces the same frame with `reason: "delegation"` — there is no separate `delegation` event type |
| `pong` | — | Reply to `ping`; also the 30 s keepalive |
| `error` | `message` | Malformed command, invalid base64, publish/send failure |
| `system.health_verdict` / `system.upgrade_state` | `data` (same object as on `GET /events`) | (#1351) The M1 health verdict or its upgrade input changed; every `/ws` and `/ws/direct` session. See the SSE table |
| `system.network_resume` | `data` (same object as on `GET /events`) | Host sleep/wake, local interface change, or confirmed external IP change triggered resume recovery; every `/ws` and `/ws/direct` session (`x0x_client::daemon::SystemNetworkResumeEvent` decodes `data`) |
| `harness.foreign_wake_blocked` | `data` (same object as on `GET /events`) | A local harness stopped accepting cross-owner wakes because its CLI version is not the verified one; every `/ws` and `/ws/direct` session |
| `harness.foreign_wake_unblocked` | `data` (same object as on `GET /events`) | An earlier `harness.foreign_wake_blocked` no longer applies; every `/ws` and `/ws/direct` session |
| `direct_send.delivered` | `data` (`logical_id`, `request_id`, `agent_id`, `status`, `late`, `payload_digest`, `delivered_at_ms`, `sub_agent_id?`) | A durable direct send delivered (`late: false` on an in-time ACK or outbox pass; `late: true` when settled by a late ACK after timeout/expiry/cancel/fail); every `/ws` and `/ws/direct` session (no payload bytes) |
| `direct_send.failed` | `data` (`logical_id`, `request_id`, `agent_id`, `error`, `reason`, `retry_count`, `payload_digest`, `failed_at_ms`, `sub_agent_id?`) | A queued durable direct send failed with a non-retryable error or blocked/removed recipient and was committed; every `/ws` and `/ws/direct` session (no payload bytes) |
| `direct_send.cancelled` | `data` (`logical_id`, `request_id`, `agent_id`, `payload_digest`, `cancelled_at_ms`, `sub_agent_id?`) | A queued durable direct send was cancelled via `DELETE /direct/receipts/:logical_id` and committed; every `/ws` and `/ws/direct` session (no payload bytes) |
| `direct_send.expired` | `data` (same object as on `GET /events`, plus optional `sub_agent_id`) | (#2359) A queued durable direct send expired past `deliver_until_ms` and was committed to the outbox store; every `/ws` and `/ws/direct` session (`x0x_client::daemon::DirectSendExpiredEvent` decodes `data`) |
| `exec.completed` | `data` (same object as on `GET /events`) | An async exec run finished. Durable API token only. See [Async runs](#async-runs) |
| `direct.request.accepted` | `data` (`id`, `accepted_ids`, `accepted_count`, `sender_agent_id`, `trusted_sender`, `dm_allowed`) | Local outcome emitted when `POST /direct/requests/:id/accept` commits an accepted DM request; every `/ws` and `/ws/direct` session (zero wire traffic) |
| `direct.request.dropped` | `data` (`id`, `dropped_id`, `sender_agent_id`, `blocked_sender`) | Local outcome emitted when `DELETE /direct/requests/:id` drops a queued DM request; every `/ws` and `/ws/direct` session (zero wire traffic) |
| `harness_unread_manual_wake` | `data` (same object as on `GET /events`) | Messages to a harness enrolled with `auto_wake: false` are still unread after 30 s; every `/ws` and `/ws/direct` session |

#### Forwarded broadcast events

`/ws` and `/ws/direct` forward these `GET /events` types as
`{"type":"<event>","data":{...}}`, with the same `data` object. No `subscribe`
command is needed.

| `type` | Session token |
|---|---|
| `status` | Delivered |
| `file:offer`, `file:request`, `file:accepted`, `file:rejected`, `file:declined`, `file:progress`, `file:failed`, `file:complete`, `file:deleted` | Delivered |
| `identity.revoked` | Delivered |
| `owner.synced` | Delivered only when `registers` has `devices` or `home`, and with only those names in it |
| `group.discovered` | Delivered, except for a Home or `OwnerCertified` group that this daemon holds |
| `group.secure_message` | Delivered, except for a Home or `OwnerCertified` group |
| `kv:changed`, `kv:evicted`, `task:changed` | Delivered only when every identifier passes the check below |
| `group.join_status`, `group.keys_ready`, `group.epoch_changed`, `group.join_request_outcome`, `group.member_changed`, `group.updated` | Filtered and redacted as on `GET /events`; see [Group lifecycle events](#group-lifecycle-events) |
| `rider:refreshed`, `rider:refresh_vetoed`, `rider:token_reuse_revoked` | Withheld |
| `grant.issued`, `grant.renewed`, `grant.received`, `grant.refused`, `grant.revoked` | Withheld |
| `names.suggestion_received`, `names.changed` | Withheld |
| `key_move.*` | Withheld |

The durable API token receives all of them. `kv:evicted` carries `store_id`, `key` and
`evicted_keys`.

The forwarder selects by prefix: `direct_send.`, `direct.request.`, `group.`,
`grant.`, `file:`, `rider:`, `kv:`, `task:`, `owner.`, `presence.`,
`identity.`, `system.`, `harness.`, `names.` and `key_move.`. A later event under one of these prefixes arrives
without a new frame type, so ignore any `type` you do not know. `message`
events for REST `/subscribe` subscriptions and unlisted types are not
forwarded.

A session token is refused by default:

- `rider:`, `grant.`, `names.`, `key_move.`, `harness.` and forwarded `system.*`
  events are withheld. So are `owner.*` and `identity.*` events other than the
  ones in the table. The dedicated `system.health_verdict`, `system.upgrade_state`,
  `system.report_received` and `system.network_resume` frames are still
  delivered.
- The six group lifecycle events follow the
  [`GET /events` rules](#group-lifecycle-events).
- Other `group.*` events, except `group.discovered`, need a non-empty `group_id` of a group this daemon knows.
  Events for Home and `OwnerCertified` groups are withheld.
- `kv:*` and `task:*` events need at least one identifier among `store_id`,
  `list_id`, `topic` and `group_id`. Each one present must be a non-empty
  string. One that names a Home, `OwnerCertified` or unknown group withholds
  the event. A `null` or empty identifier also withholds it, with one
  exception: the lag notice (`"lagged": true` with a `null` `store_id` or
  `list_id`, and no other identifier) is delivered.

A withheld event produces no frame and no `resync`.

`grant.data_changed` has its own frame and is not forwarded this way. Only the
durable API token receives it and its `resync`.

#### What to re-read on `resync`

| `stream` | Cause | Re-read |
|---|---|---|
| `direct.request` | The DM-request receiver or the broadcast receiver lagged, or a `direct.request` frame was dropped | `GET /direct/requests`, or reconnect to `/ws/direct?backfill=N` |
| `group.join_request` | The broadcast receiver lagged, or a `group.join_request` or `group.join_request.*` frame was dropped | `GET /groups/:id/requests` for each group you administer |
| `grant.data_changed` | The broadcast receiver lagged, a `grant.data_changed` frame was dropped, or this daemon dropped or could not yet verify inbound notices (durable API token only) | `/grants/data/:agent/:group/:store` for each granted store you show, or reconnect to `/ws?backfill=N` |
| `direct_send` | The broadcast receiver lagged, or a `direct_send.delivered` frame was dropped | `GET /direct/receipts/:logical_id` for each durable send you track |
| `direct_message` | This `/ws/direct` client read too slowly and the daemon dropped its oldest queued DMs | `GET /history`, or reconnect to `/ws/direct?backfill=N` |
| `identity.revoked` | The daemon lost `identity.revoked` or `grant.revoked` events before it could send them | `GET /identity/revocations` |
| `broadcast` | The broadcast receiver lagged, or a `file:request` or `group.secure_message` frame was dropped | Everything you show that is fed by broadcast events: `GET /files/requests`, `GET /files/transfers`, `GET /stores/:id/keys` for each open store, `GET /task-lists/:id/tasks` for each open list, `GET /groups/:id`, `GET /groups/:id/members`, `GET /groups/:id/join-status`, `GET /calls`, `GET /status` and `GET /health`. With the durable API token, also `GET /owner/riders`, and `GET /exec/run/:request_id` for each async run you wait for |
| `a2a` | The broadcast receiver lagged. Sent only to a durable-owner socket (on `/ws/direct`, only with `?include_protocol=true`) | Nothing for `a2a.push`: the missed pushes that the daemon still retains follow this frame. For `a2a.stream`, use `tasks/resubscribe` |
| `topic` | This session read a subscribed topic too slowly and lost `message` or `mention` frames. `topic` names the subscription | `GET /history?scope=topic:<topic>` |

A `resync` does not say which event was lost. Broadcast lag sends
`direct.request`, `group.join_request`, `direct_send` and `broadcast`, and also
`grant.data_changed` with the durable API token. It also sends `a2a`, followed
by the retained `a2a.push` frames, but only to a durable-owner socket, and on
`/ws/direct` only with `?include_protocol=true`. A lost `gui.show` is not replayed.

**Live `message` delivery is best-effort.** After a subscriber restart,
subscribe-time anti-entropy can re-serve messages from the sender's roughly
60-second cache, so applications should expect duplicate frames. Under
backpressure, the daemon may also drop topic frames, and then sends a `resync`
with `stream: "topic"` (`ws_outbound_dropped` counts the full-queue drops). A live frame carries
`transport_msg_id` when the inbound frame is a validated legacy v2 eager
message and x0x bound that `MessageHeader.msg_id` to this delivery. x0x
copies that id. It does not derive one from the payload bytes. Current
peers send key-cache v3 frames. x0x does not treat a v3 header id as
authenticated, so a live frame on the 0.47.x or 0.48.0 fleet usually omits
`transport_msg_id`. When that metadata is absent, or the id cannot be bound
to this delivery, the frame omits `transport_msg_id` (the key is absent, not
null). That id is not the local `HistoryRecord.msg_id` and not the ADR 0029
application id (`msg_id` on a decoded signed-group message, and on `mention`
frames). History backfill frames omit `transport_msg_id`. The event promises
neither exactly-once delivery nor a complete feed; do not assume at-least-once
delivery. Applications needing exactly-once effects must carry their own
unique application ID to suppress duplicates and use a separate reconciliation
path for missed messages. A decoded signed-group payload may provide a
canonical application message ID for that format.

**Fork-quarantine annotation (ADR-0066 §3d).** When a group is
fork-quarantined on this node, its group-scoped frames are **labelled, never
refused and never dropped** — the WS plane is the live mirror of the
annotated history reads, and an operator watching an incident must not lose
the stream. Two frame classes carry the label:

For a session bearer without active local membership in the group, backfill
`message` and `live` frames and structured `mention` frames still arrive, but
omit `fork_quarantined` and `fork_quarantine`. Durable operator connections
and sessions with an active local seat keep the annotation. Raw live gossip
`message` frames remain unchanged.

- `mention` frames on the group's topic channel;
- ADR-0023 `subscribe` **backfill** frames for a group topic — the replayed
  `message` rows and the `live` boundary frame that closes the backfill.

```json
{"type":"live","topic":"x0x.groups.public.<GROUP_ID>",
 "fork_quarantined":true,
 "fork_quarantine":{"clear_with":"POST /groups/:id/quarantine/clear",
   "scopes":[{"scope":"group:<GROUP_ID>","revision":9,
              "observed_at_ms":1788091300000,"no_anchor":true}]}}
```

- Both keys are **absent entirely** (never `null`, never `false`) when the
  group is not quarantined, so unaffected groups, all non-group topics and
  the `/ws/direct` DM backfill are byte-identical to before.
- The per-scope object is the same shape the 409 `fork_quarantined` body and
  the annotated `/history` envelopes use, so one parser serves both planes.
  `scopes` always holds exactly one entry here: a WS frame belongs to one
  group. `no_anchor: true` means nothing will clear the marker
  automatically — `clear_with` is the only exit.
- The label rides the annotation rather than the `error` frame because
  `error` carries only `message`, with nowhere to put a matchable code.
- A labelled `reason: "delegation"` mention describes what was **observed**,
  not what was authorized: the grant itself is refused independently.
- The marker is read when each frame is emitted, so a session that
  subscribed before the marker was set starts seeing the label on its next
  frame and stops on the next frame after a manual clear — no reconnect.
- Live gossip `message` frames (the raw topic plane, like the `publish`
  verb) are not annotated; use `mention` frames or a `/history` read for
  the labelled view.

**Delivery semantics and back-pressure contract (issues #122 / #147 / #149 / #287).**
Each WebSocket session has one bounded outbound queue (1024 frames) between
the daemon's feeders and the socket writer; it is the daemon's only memory
bound against a local client that stops reading. When that queue is full:

- **topic, control and error frames are dropped** and counted in
  `ws_outbound_dropped`. A topic drop also latches one coalesced `resync` with
  `stream: "topic"` per topic; control frames are best-effort. These frames may
  fill the whole queue;
- **request frames are dropped and latch a `resync`**: `direct.request`,
  `group.join_request`, `group.join_request.*`, `grant.data_changed`,
  `direct_send.delivered`, `file:request` and `group.secure_message`. They are counted in
  `ws_outbound_dropped`. The session gets one coalesced `resync` per stream
  when the writer has capacity (`file:request` and `group.secure_message` use the `broadcast` stream);
- **`file:progress` frames are dropped** and counted in `ws_outbound_dropped`,
  with no `resync`. A later progress or `file:complete` frame replaces them;
- **every other frame is critical and closes the session**: granted direct
  messages, the keepalive, `call.*`, `gui.show`, `system.*`, live `a2a.*`,
  the other `direct_send.*` frames, `direct.request.accepted`, `direct.request.dropped`, `status`, `file:offer`, `file:complete`, `kv:*`,
  `task:*` and the remaining forwarded events. The session closes with close code
  `1013` ("Try Again Later"), counted in `ws_slow_consumer_closes`. A 30 s
  keepalive pinger feeds this path unconditionally, so a stalled reader is
  detected within roughly one interval of saturation regardless of topic
  flow — it never needs a DM to arrive.

Request and `file:progress` frames are dropped early, when only 64 of the 1024
slots are free. Those slots stay available for critical frames, so a flood of
stranger requests or progress updates cannot cause a `1013` close. Topic
frames may use them, because the keepalive detects a stalled reader by finding
the queue full. A reader that stalls under request or progress traffic alone
is therefore closed only after other frames use the reserve.

When the close fires, the session writer first tries to flush the Close(1013)
frame within its flush budget (`[ws] slow_close_flush_ms`, default 2 s). If
that budget expires against a still-stalled socket, the writer exits and the
daemon's connection cleanup takes over: it holds the socket open for a 3 s
grace window and keeps retrying the flush. A client that resumes draining
anywhere inside that grace — even after the writer's own budget has expired —
still receives Close(1013) after its kernel-buffered backlog; only a client
that stays stalled past the grace sees the connection torn down. Treat `1013`
as "resubscribe and reconcile from history" (`?backfill=N` on `/ws/direct`,
or `GET /history?scope=topic:…`) — frames dropped from a full queue are not
re-sent. Back-pressure is confined to the offending session: the daemon's
REST plane (including concurrent `POST /publish` traffic that is filling the
stalled session's queue) must keep serving 200s throughout the stall, close,
and teardown — this is pinned end-to-end by the ignored integration tests
`ws_stalled_reader_fills_queue_and_closes_1013` and
`ws_slow_close_frame_survives_flush_budget_expiry` (#287).

#### Reconnect and replay

SSE events on `/events`, `/direct/events`, `/presence/events`, and `/peers/events` carry no event IDs and do not consume `Last-Event-ID`; `/events` emits `event: resync` (`{"type":"resync","stream":"direct.request"}`, `"group.join_request"`, `"direct_send"`, `"group.lifecycle"`, `"broadcast"`, `"identity.revoked"`, or, for the durable owner token only, `"grant.data_changed"`, `"exec"` and `"a2a"`), `/peers/events` emits it with `"stream":"peer-lifecycle"` (read `GET /peers`), and `/direct/events` emits `event: resync` (`{"type":"resync","stream":"direct.request"}`, `"direct_send"` or `"direct_message"`) if an upstream receiver lags (use `?backfill=N`, `GET /direct/requests`, `GET /groups/:id/requests`, `GET /direct/receipts/:logical_id`, or `/grants/data/:agent/:group/:store` to reconcile; for `group.lifecycle`, which has no backfill, read `GET /groups/:id`, `GET /groups/:id/members` and `GET /groups/:id/join-status`; for `exec`, read `GET /exec/run/:request_id`). By contrast, `/rider/events` emits opaque monotonic `r1:<high_water>:<seq>` `id:` cursors and accepts `?cursor=` (or `?after_id=`), emitting `event: resync` with `"stream":"inbox"` when a requested cursor predates the retained floor, `"stream":"direct_send"` on broadcast lag when the rider holds `dm:send`, and `"stream":"tasks"` on broadcast lag when the rider holds `tasks:read`/`tasks:write` and at least one granted group; reconcile late-verified inbox rows via `GET /rider/inbox`. A new `/presence/events` connection begins from
an empty local comparison map, so currently discovered agents may be emitted as
`online` state again. Treat presence events as state updates, not an exact
transition log.

A closed WebSocket session loses its topic subscriptions. Reconnect with a
valid session token (mint a new one if the old token expired), resubscribe, and
request `{"backfill":{"limit":N}}` where appropriate. Backfill and its `live`
marker are best-effort: no history runtime or a failed query can still produce
the marker, and WebSocket replay rows plus the marker use the droppable control
queue. Do not checkpoint completeness from `live`; reconcile durable messages
through the retained local history for the relevant `dm:<agent_hex>`,
`group:<stable_id>`, or `topic:<name>` scope. A client that does not already
hold that scope string can enumerate the scopes still holding retained rows
with [`GET /history/scopes`](#scope-discovery--get-historyscopes-issue-275) —
which reports local retention only and, like `live`, is not a completeness
claim:

```text
GET /history?scope=topic:topic-a&limit=100
→ {"ok":true,"count":100,"next_before_id":731,"records":[...]}
GET /history?scope=topic:topic-a&limit=100&before_id=731
```

Each response is newest-first. Consume `records`, deduplicate by their stable
`msg_id` (or local row `id` where appropriate), and pass `next_before_id` as
the next request's `before_id` until `records` is empty or reaches a boundary
the client already knows. This can recover only history still retained by that
daemon; it cannot recover missing or pruned history, or transient presence and
file events that are not durable-history rows.

**What is deliberately *not* a WS/SSE event:** Home renames, member changes
and rekeys (REST/state-commit operations — re-fetch `GET /home` or the group
state), sync/device enrollment (REST surface — `x0x sync enroll` from the CLI), voice call signaling (DM payloads
prefixed `x0x-voice-sig-v1\n`, ADR-0042), and rider provenance (a signed field
*inside* group-message payloads). `mention` is the only Home-Suite-specific
structured push.

### SSE streams

| Stream | `event:` name | `data:` shape |
|---|---|---|
| `GET /events` | `message` | outer `{"type":"message","data":{subscription_id, topic, payload, sender?, verified, trust_level?, received_at, received_at_utc}}` — only for active REST `/subscribe` subscriptions |
| `GET /events` | `file:accepted` / `file:rejected` / `file:failed` / `file:progress` | `{"transfer_id","direction":"Sending"\|"Receiving","remote_agent_id","filename","status","bytes_transferred","total_size","started_at_unix_ms","started_at_utc","completed_at_unix_ms"?,"completed_at_utc"?,"error"?}` in `data`, on both the sending and the receiving daemon. `file:accepted` is sent each time a transfer goes from `Pending` to `InProgress`; an accept that the sender does not confirm goes back to `Pending` without an event, and the accept call returns 500. `file:progress` is sent at most once per 250 ms for each transfer and never after its terminal event. Each transfer has one terminal event on each daemon: the first terminal status stands |
| `GET /events` | `file:declined` | `{"transfer_id","direction":"Receiving","remote_agent_id","filename","total_size","received_at_unix_ms","received_at_utc"}` in `data` — a stranger request was declined on this daemon |
| `GET /events` | `file:deleted` | `{"transfer_id","direction":"Sending"\|"Receiving","remote_agent_id","filename","status","bytes_transferred","total_size","started_at_unix_ms","started_at_utc","completed_at_unix_ms"?,"completed_at_utc"?,"error"?,"file_deleted":<bool>}` in `data` — a transfer record was deleted locally via `DELETE /files/transfers/:id` |
| `GET /events` | `file:offer` / `file:request` / `file:complete` | outer `{"type":"file:offer"\|"file:request"\|"file:complete","data":{...}}`; `file:offer` (trusted offers in `/files/transfers`) and `file:request` (offers queued in `/files/requests`; not emitted for inbound offers since #2476) carry `transfer_id`, `filename`, `size`, `sender`, `received_at_unix_ms`, `received_at_utc`, while `file:complete` carries the `file:accepted` fields (including `started_at_unix_ms`, `started_at_utc`, `completed_at_unix_ms`, `completed_at_utc`) and `sha256`, on both daemons. Only the receiver has `path`, and there `filename` is the name of the stored file |
| `GET /events` | `kv:changed` | (#1094) `{"type":"kv:changed","data":{"store_id":"<topic>","origins":["local"\|"remote"]}}` — a KV store this daemon has open changed: a local write or delete, or a merged peer record or direct delta. Notices within 200 ms are merged into one event per store. No keys or values: read the store through `/stores/:id/*`. `{"store_id":null,"lagged":true}` means notices were lost; re-read every store you show |
| `GET /events` | `kv:deleted` | `{"type":"kv:deleted","data":{"store_id":"<topic>"}}` — emitted when `DELETE /stores/:id` removes a local KV store (`kv` webhook selector) |
| `GET /events` | `grant.data_changed` | `{"type":"grant.data_changed","data":{"grant_id":"<64-hex>","agent_id":"<64-hex>","group_id":"<group>","store_id":"<store>","revision":<u64>,"received_at":<ms>,"received_at_utc":"<rfc3339-ms>"}}` — a granted store covered by an active received `ShareCap::Data` grant mutated on `agent_id`. Coalesced on the grantor (200 ms window, 1/s max per store); no keys or values: re-read through `/grants/data/:agent/:group/:store` |
| `GET /events` | `task:changed` | (#1094) `{"type":"task:changed","data":{"list_id":"<topic>","origins":["local"\|"remote"]}}` — a task list this daemon has open changed: a local add, claim, complete, reorder or board migration, or a merged peer delta. Merged per 200 ms window like `kv:changed`; no task content: read the list through `/task-lists/:id/*`. `{"list_id":null,"lagged":true}` means notices were lost |
| `GET /events` | `task:deleted` | `{"type":"task:deleted","data":{"list_id":"<topic>"}}` — emitted when `DELETE /task-lists/:id` removes a local task list (`task` webhook selector) |
| `GET /events` | `system.health_verdict` | (#1351) `{"type":"system.health_verdict","data":{"verdict":"ok"\|"degraded"\|"error","previous":"<verdict>","reasons":["..."],"at_unix":<secs>}}` — the M1 `/health` verdict changed. Checked every 5 s by the health refresher; the first check after start is the baseline and emits nothing, so read `GET /health` for the current value. `reasons` use the redacted wording (no measured values) |
| `GET /events` | `system.upgrade_state` | (#1351) `{"type":"system.upgrade_state","data":{"state":"ok"\|"degraded"\|"error","previous_state":"<state>","update_available":<bool\|null>,"latest_version":"<v>"\|null,"handoff_pending":<bool>,"failed_artifact":<bool>,"at_unix":<secs>}}` — the M1 upgrade input of `/health` changed (its state, `update_available`, `latest_version`, `handoff_pending` or `failed_artifact`; the check age alone is not a change). Same cadence and baseline rule as `system.health_verdict` |
| `GET /events` | `system.network_resume` | `{"type":"system.network_resume","data":{"reason":"sleep_wake"\|"interface_change"\|"external_addr_change","jump_secs"?:<secs>,"at_unix":<secs>}}` — emitted when the sleep/wake and interface/NAT watcher triggers recovery (`jump_secs` is present only for `"sleep_wake"`). `x0x-client` exports `SystemNetworkResumeEvent` to decode `data` from push streams (`DaemonClient` does not subscribe to SSE/WS streams directly) |
| `GET /events` | `harness.foreign_wake_blocked` | `{"type":"harness.foreign_wake_blocked","data":{"label","bin","reason":"version_mismatch"\|"version_probe_failed","expected_version","installed_version":<string\|null>,"at_unix":<secs>}}` — a local harness stopped accepting cross-owner wakes because its CLI version is not the verified one. Sent once for each new cause (`harness` webhook selector) |
| `GET /events` | `harness.foreign_wake_unblocked` | `{"type":"harness.foreign_wake_unblocked","data":{"label","reason":"version_verified"\|"harness_updated"\|"harness_removed","at_unix":<secs>}}` — an earlier `harness.foreign_wake_blocked` no longer applies. After `harness_updated` the version is not checked yet; the next cross-owner wake checks it and may block the harness again (`harness` webhook selector) |
| `GET /events`, `GET /direct/events` | `direct_send.delivered` | `{"type":"direct_send.delivered","data":{"logical_id":"<id>"\|null,"request_id":"<32-hex>","agent_id":"<64-hex>","status":"delivered"\|"delivered_late","late":<bool>,"payload_digest":"<64-hex>","delivered_at_ms":<ms>,"sub_agent_id"?:<64-hex>}}` — emitted once when a durable direct send delivers (`late: false` on an in-time ACK or outbox retry; `late: true` when settled by a late ACK after timeout, expiry, failure, or cancellation; no payload bytes). Also delivered on `GET /rider/events` when `sub_agent_id` matches the rider and its live token holds `dm:send` |
| `GET /events`, `GET /direct/events` | `direct_send.failed` | `{"type":"direct_send.failed","data":{"logical_id":"<id>"\|null,"request_id":"<32-hex>","agent_id":"<64-hex>","error":"<code>","reason":<string\|null>,"retry_count":<n>,"payload_digest":"<64-hex>","failed_at_ms":<ms>,"sub_agent_id"?:<64-hex>}}` — emitted once after a queued durable send commits `failed` (no payload bytes; also on scoped `GET /rider/events`). `reason` is additive and gives the stored failure reason, such as the recipient's policy reason or a rider re-check failure (`sender_revoked`, `sender_token_inactive`, `delegation_expired`, `delegation_invalid`, `target_blocked`, `target_not_allowed`, `target_machine_mismatch`); it is `null` when no reason was stored |
| `GET /events`, `GET /direct/events` | `direct_send.cancelled` | `{"type":"direct_send.cancelled","data":{"logical_id":"<id>"\|null,"request_id":"<32-hex>","agent_id":"<64-hex>","payload_digest":"<64-hex>","cancelled_at_ms":<ms>,"sub_agent_id"?:<64-hex>}}` — emitted once after `DELETE /direct/receipts/:logical_id` commits `cancelled` (no payload bytes; also on scoped `GET /rider/events`) |
| `GET /events`, `GET /direct/events` | `direct_send.expired` | (#2359) `{"type":"direct_send.expired","data":{"logical_id":"<id>"\|null,"request_id":"<32-hex>","agent_id":"<64-hex>","retry_count":<n>,"last_error":<string\|null>,"expired_at_ms":<ms>,"reason"?:"approval_timeout"\|"approval_evicted","sub_agent_id"?:<64-hex>}}` — emitted once after a queued durable direct send passes `deliver_until_ms` and commits `expired` (no payload bytes; also on scoped `GET /rider/events`). `reason` is present only when a `pending` approval ends: `approval_timeout` after 7 days, or `approval_evicted` past the cap of 4,096. An event replayed on `GET /rider/events` after a daemon restart has no `reason`, and every replayed event has `retry_count` 0 and `last_error` `null`. `x0x-client` exports `DirectSendExpiredEvent` to decode `data` from push streams |
| `GET /events`, `GET /direct/events` | `direct.request.accepted` | `{"type":"direct.request.accepted","data":{"id":"<32-hex>","accepted_ids":["<32-hex>",...],"accepted_count":<n>,"sender_agent_id":"<64-hex>","trusted_sender":<bool>,"dm_allowed":<bool>}}` — local notification emitted on `POST /direct/requests/:id/accept` (owner-only; zero wire traffic) |
| `GET /events`, `GET /direct/events` | `direct.request.dropped` | `{"type":"direct.request.dropped","data":{"id":"<32-hex>","dropped_id":"<32-hex>","sender_agent_id":"<64-hex>","blocked_sender":<bool>}}` — local notification emitted on `DELETE /direct/requests/:id` (owner-only; zero wire traffic) |
| `GET /events` | `presence.agent_discovered` / `presence.machine_discovered` / `presence.machine_removed` / `presence.online` / `presence.offline` | Reactive discovery and presence transitions (`presence` webhook selector). `presence.agent_discovered` and `presence.machine_discovered` carry the `DiscoveredAgentEntry` / `DiscoveredMachineEntry` objects on initial discovery or externally visible field updates; `presence.online` carries `{"agent_id","machine_id","reachable","addresses","self_name"}` and `presence.offline` carries `{"agent_id","reason":"ttl_expired"\|"revoked"\|"evicted"}`. `presence.machine_removed` carries `{"machine_id","reason":"ttl_expired"\|"revoked"\|"evicted"}` when a machine leaves the live set of `GET /machines/discovered`, so drop that machine from your view; `revoked` also covers a machine removed with its revoked agent |
| `GET /events` | `system.revocation_status` | `{"type":"system.revocation_status","data":{"revocation_resync_required":true,"message":"..."}}` (and `{"revocation_resync_required":false}` on recovery) — pushed immediately when a revocation carrier enters or leaves resync hold, and on `/events` connect or `system` webhook startup when already held. Only the durable owner token receives it on `/events` |
| `GET /events` | `group.secure_message` | `{"group_id","msg_id":"<64-hex>","sender":"<daemon agent id>","sub_agent_id"?,"sent_at_ms","sent_at_utc","received_at"?,"received_at_utc"?,"secret_epoch","direction":"inbound"\|"outbound","stored"}` in `data` — an encrypted group message was sent with `POST /groups/:id/secure/send` or received (`received_at` and `received_at_utc` are present on `"inbound"` notices; `sent_at_utc` converts the sender's claimed `sent_at_ms` to UTC). It never has the text, the ciphertext or the mentions. When `stored` is `true` the row is already readable: `GET /history/message/:msg_id`. `stored` is `false` when history is off or the write failed. No webhook selector |
| `GET /events` | `grant.refused` | `{"grant_id","recipient","reason"}` in `data` — a recipient refused a grant that this owner issued for good: once for each refusal in a `POST /grants` or `POST /grants/:id/renew` response, and once when a queued delivery is refused later and dropped. `reason` is a refusal code of [`POST /grants`](#share-grants-adr-0070-2). Durable owner token only. No webhook selector |
| `GET /events` | `grant.issued` / `grant.renewed` / `grant.received` / `grant.revoked` | The first three carry the grant object of `GET /grants` in `data`; `grant.renewed` adds `renews` (the old grant id), and `grant.received` adds `sender` and `role` (`"received"`, or `"issued"` when this owner signed the grant on another install). `grant.revoked` carries `grant_id`, `owner`, `role`, `revoked_at` and covers local and gossiped revocations of grants this install issued or received. Durable owner token only. No webhook selector; `identity` gets the revocation as `identity.revoked` |
| `GET /events` | `names.suggestion_received` | `{"label","user_id","owner_name","machines":[{"machine_id","machine_name"}],"suggested_at"}` in `data` — a grant carried name defaults that wait for `x0x names accept`. The names are text from another owner. A repeated grant with the same names sends nothing. Durable owner token only |
| `GET /events` | `names.changed` | `{"kinds":["owners"\|"pins"\|"suggestions"\|"conflicts",...]}` in `data` — the local name store changed; re-read `GET /names`. Durable owner token only |
| `GET /events` | `key_move.authorized` / `.exported` / `.imported` / `.activated` / `.aborted` / `.retired` | A step of the agent key move took effect on this daemon (`[key_move] ceremony_enabled`). `data` has `agent_id` and `move_epoch`; the first four add `from_machine`, `to_machine` and `placement` (`"roaming"` \| `"pinned"`), and the last three add `record_hash`. `key_move.activated` is also sent when the activation arrives from the mesh for a move that involves this owner, agent key or machine. No key material or bundle. Durable owner token only |
| `GET /events` | `identity.revoked` | `{"type":"identity.revoked","data":{"kind":"agent"\|"machine"\|"binding"\|"share_grant",...,"revoked_at":<secs>,"record_hash":"<64-hex>"}}` — pushed when a verified `Agent`, `Machine`, `AgentMachineBinding`, or `ShareGrant` (`x0x.revocation.v3`) revocation record is newly applied locally (`identity` webhook selector) |
| `GET /events` | `owner.synced` | `{"type":"owner.synced","data":{"generation":<u64>,"registers":["devices"\|"agents"\|"harnesses"\|"names"\|"profile"\|"home"\|"user_trust",...]}}` — 100 ms-coalesced notice pushed when `OwnerSync` Tier-1 registers change from a remote CRDT merge or local mint/enrollment (`owner` webhook selector) |
| `GET /events` | `group.discovered` | `{"type":"group.discovered","data":{"group_id","shard_kind":"tag"\|"name"\|"id","shard":<u32>,"name","description","tags","revision":<u64>,"withdrawn":<bool>}}` — pushed when a subscribed directory shard inserts or updates a verified `GroupCard` (`group.discovered` webhook selector; unchanged re-inserts and re-signs that change only timestamps emit nothing, and neither does card expiry) |
| `GET /events` | `exec.completed` | `{"type":"exec.completed","data":{"request_id":"<32-hex>","agent_id":"<64-hex>","state":"completed"\|"failed","code","signal","duration_ms","truncated","denial_reason","error_kind"}}` — an async exec run finished. Durable API token only. No argv, stdout or stderr. See [Async runs](#async-runs) |
| `GET /events` | `harness_unread_manual_wake` | `{"type":"harness_unread_manual_wake","data":{"label":"<label>","unread_count":<n>,"sender_id":"<64-hex>","same_owner":<bool>}}` — messages to a harness enrolled with `auto_wake: false` are still unread 30 s after they arrived. At most one event per harness per 30 s, and none again for the same messages. `unread_count` counts the unread messages alerted since the daemon started (up to 256); `sender_id` (rider sub-agent id, or daemon agent id) and `same_owner` describe the newest one. No message text |
| `GET /events` | `group.join_status` / `group.keys_ready` / `group.epoch_changed` / `group.join_request_outcome` / `group.member_changed` / `group.updated` | outer `{"type":"<event>","data":{...}}`; the fields are in **Group lifecycle events** |
| `GET /presence/events` | `presence` | `{"event":"online","agent_id","reachable"}` / `{"event":"offline","agent_id"}` / `{"event":"machine_removed","machine_id","reason"}` (no `agent_id`; same `reason` values as `presence.machine_removed` on `/events`; the opening snapshot lists agents only, and a removal missed by a slow client is not replayed) (driven reactively from discovery-cache broadcast and deadline-driven TTL expiry, with no polling loop) |
| `GET /direct/events` | `direct_message` | flat DM row (`sender`, `machine_id`, `payload`, `content_type`, `received_at`, `received_at_utc`, `verified`, `trust_decision?`, `observed_origin?`, `request_id?`, `msg_id?`); omits protocol frames by default (`?include_protocol=true` opts in, durable owner token only); `?backfill=N` attempts to replay `history_direct_message` rows (with additive `direction`: `"inbound"` \| `"outbound"`, `received_at_utc`, plus `msg_id` and `request_id?`) then emits `live` `{}` even when history is unavailable or its query fails; 15 s keepalive is a `ping` comment |
| `GET /peers/events` | `peer-lifecycle` | `{"peer_id","event","at_ms"}` — `event` is the Debug text of the transition (`Established`, `Replaced`, `Closing`, `Closed`, `ReaderExited`); treat as open string |

## Voice and calls (ADR-0042, ADR-0073)

Call **lifecycle** is a REST surface (ADR-0073 slice 1): ring, accept, reject,
hang up, and inspect calls, with `call.incoming` / `call.state` events on
`/events` and `/ws`. **Media** for an accepted call goes over
`GET /calls/:id/media`, a WebSocket. It needs a daemon built with the `voice`
cargo feature. Default builds answer `501`.

| Method | Endpoint | CLI | Purpose |
|---|---|---|---|
| POST | `/calls` | `x0x call <agent_id> [--video] [--video-codec <CODEC>]...` | Ring an agent (audio, optionally video); the callee must pass trust and connect-ACL gates. Body: `{"agent_id":"<64-hex>","video":false,"video_codecs":["vp8"]}`; `video_codecs` is optional |
| GET | `/calls` | `x0x call list` | List calls with gate and lifecycle counters |
| GET | `/calls/:id` | `x0x call show <call_id>` | Show one call's lifecycle state |
| POST | `/calls/:id/accept` | `x0x call accept <call_id> [--video-codec <CODEC>]...` | Answer a ringing incoming call. Optional body: `{"video_codecs":["vp8"]}`. An empty body works. Invalid JSON or an unknown field now gets `400`; v0.71 and older ignored the body |
| POST | `/calls/:id/reject` | `x0x call reject <call_id>` | Decline a ringing incoming call |
| POST | `/calls/:id/hangup` | `x0x call hangup <call_id>` | End or cancel a call |
| GET | `/calls/:id/media` | `x0x call media <call_id> [--type audio\|video\|screen\|data\|rtcp]` | WebSocket that carries one accepted call's media (the CLI prints the URL). Durable owner token only |

One peer may have at most 2 incoming calls ringing at once. The daemon drops
more invites from that peer and counts them in `stats.invites_dropped_peer_limit`.
A refused invite raises a local `call.state` event (`reason: refused`) at most
once per minute for each peer. The daemon tracks at most 64 such peers at a time;
refusals from further peers raise no event. `stats.invites_refused` counts every
refusal, and `stats.refused_events_suppressed` counts those with no event.

A callee that restarted may not be able to verify a trusted caller yet. Its
daemon then ends the call, and the caller's call object shows `state: ended` with
`reason: not_verified`. The caller's daemon also announces its identity again, at
most once every 30 seconds, so the call can be retried after a short pause. A
caller on an older version sees `reason: remote_hangup`. A caller that the callee
does not trust gets no answer, and its call ends as `missed` after 30 seconds.

#### Video codec negotiation

`video_codecs` is an ordered list, best first. The caller sends its list in the
invite. The callee answers with the codecs it chose. Both sides see the lists on
the call object as `video_codecs` (offered) and `accepted_video_codecs`. An
absent list means that side named no codecs, as an older peer does.

The daemon does not read the names. Use `vp8`, `h264` and `av1`, or a WebCodecs
string such as `avc1.42E01F`. A list has at most 16 names of 1 to 64 characters:
ASCII letters, digits, `.`, `-` and `_`. The daemon answers `400` to any other
list from its own client, and ignores one from a peer. `x0xd` has no video
codec: applications encode and decode.

#### Call media WebSocket

`GET /calls/:id/media?type=audio|video|screen|data|rtcp` (default `audio`) attaches to an
accepted call. The peer comes from the call record, so there is no peer
parameter.

- **Authentication:** send the durable API token in the `Authorization: Bearer`
  header. Session and rider tokens get `403`. A `?token=` query gets `401`. If
  the request has an `Origin` header, it must be a literal loopback IP address
  (`http://127.0.0.1:<port>`); `localhost` is refused.
- **Frames:** one binary message is one frame of 1 byte to 1 MiB, or to 64 KiB
  (65,536 bytes) on `rtcp`. An `audio` message must be an `AudioDatagram` of at
  most 1188 bytes: version `1` (u8), flags (u8), sequence (u32), capture time in
  ms (u48), all big-endian, then the Opus payload. The daemon does not encode,
  decode or reorder audio, so the client needs a jitter buffer.
- **Video and screen frames:** one message is one encoded picture. It has the
  same 12-byte header as audio, then the codec payload. Set flag bit 1 (`0x02`)
  on a keyframe, which is a picture that decodes without any earlier one. Leave
  the other flag bits at 0. The whole message can be up to 1 MiB.
- **Delivery:** audio uses QUIC datagrams when both daemons support them, and a
  reliable stream otherwise. The other types use one reliable stream each
  between the daemons. Each direction of each socket queues at most 64 frames and
  4 MiB. When an `audio`, `data` or `rtcp` queue is full, the oldest frames are
  dropped. Frames sent before the peer attaches can be lost.
- **Dropped video:** a full `video` or `screen` queue drops up to the next
  keyframe. If it holds none, it drops every frame until a keyframe arrives. The
  same happens after a send to the peer fails, except that a failed keyframe is
  sent again after a short pause if no newer keyframe is queued. So each
  socket starts at a keyframe, and never gets a frame whose keyframe the daemon
  dropped.
- **Keyframe requests:** send standard RTCP PLI or FIR packets on the `rtcp`
  type. The daemon carries them and does not read or create them. The receiver
  must ask for a keyframe when it attaches, when `seq` skips, and when no frame
  arrives for a while. The daemon does not tell the sender about a drop, so a
  sender that makes no regular keyframes depends on these requests.
- **Priority:** each type has its own socket, queue and stream, so queued video
  does not hold up `rtcp`. On a shared connection the daemon sends queued
  `audio` and `rtcp` data before `video`, `screen` and `data`.
- **Sessions:** open one socket for each type. Calls with different peers can
  carry media at the same time. The media wire names a type but no call, so one
  type can be open only once for each peer machine. A second attach gets
  `409 media_busy`. Both sides must attach with the same `type`; a stream for a
  type that is not open is reset. The `data` lane (`0x24`) is shared with
  `GET /ws/webrtc`: holding it on either route makes the other return
  `409 media_busy`, and a call's `type=data` socket on one peer will connect to
  a `/ws/webrtc` session on the other (the call side still drops its oldest
  frames when its queue is full).
- **Audio-only calls:** `video` and `screen` can be opened on any accepted call,
  so an application can add them during the call. Nothing is captured or shown
  unless an application on that side opens the type.
- **State:** the call goes from `connecting` to `active` when the first frame is
  sent or received. This does not show that the peer plays audio.
- **Reconnect:** closing the socket does not end the call. Attach again, or
  hang up. The daemon needs a moment to release the old session, so an attach
  straight after a close can get `409 media_busy`. Retry after a short pause.

| Status | `reason` | Meaning |
|---|---|---|
| 400 | — | Unknown `type` |
| 403 | `origin_not_allowed` | `Origin` is not a loopback address |
| 403 | `revoked`, `not_verified`, `untrusted`, `not_in_connect_acl` | The peer does not pass the media gates. A `Call` grant alone rings but does not open media |
| 404 | — | Unknown call |
| 409 | `call_not_accepted` | The call is ringing or has ended |
| 409 | `media_busy` | This type is already open with this peer machine, or its last session is still closing |
| 501 | `voice_not_built` | The daemon was built without the `voice` feature |
| 503 | — | The media link could not start, or the daemon is shutting down |

| Close code | Meaning |
|---|---|
| 1000 | The call ended |
| 1001 | The daemon is shutting down |
| 1002 | A message was unreadable, or larger than 1 MiB |
| 1003 | A message was not binary |
| 1007 | A frame was empty, or an audio or video header was invalid |
| 1008 | The peer was revoked, or no longer passes the media gates. The daemon checks at each revocation and every second |
| 1009 | An `audio` or `rtcp` frame was too large |
| 1011 | The media link closed |

The media plane (what the accepted call carries):

- **Signaling** rides direct messages: payloads prefixed `x0x-voice-sig-v1\n`
  followed by the serialized `SignalingMessage`
  (`CapabilityExchange → ConnectionConfirm → ConnectionReady`). They are
  classified Ephemeral (`content_type: "protocol/voice_signaling"`) by the
  ADR-0023 taxonomy — control traffic, not conversation history — and are
  omitted from `/direct/events` and `/ws/direct` unless the client opts in
  with `?include_protocol=true` and the durable owner token.
- **Media** ride `WebRtcV1` (0x04) byte-streams: one lane byte, then u32-BE
  length records. The lane bytes are `audio` 0x20, `video` 0x21, `screen` 0x22,
  `rtcp` 0x23 and `data` 0x24.
  The unreliable-datagram lane is **opt-in** via a mutual capability advert
  exchanged over the signaling DMs; until (and unless) the peer advertises
  back, audio keeps the reliable stream. Calls inherit ordinary identity,
  trust, and ACL gates.
- **Library sessions:** an `X0xLinkTransport` carries all five lanes, or one
  after `with_lane`. A second session for the same lane and peer machine gets
  `SessionConflict`. Demo: `--example voice_call`.
- **Multi-party mesh** (ADR-0042 design-bounds it at four participants), SFU,
  and browser access are recorded **ADR follow-ups**, not shipped.
- **Media surface today:** `GET /calls/:id/media` above, and the `x0x::voice`
  library module (adapters: `X0xSignaling`, `X0xLinkTransport`), both behind
  the `voice` cargo feature. There is no GUI call button yet.

### GUI

| Method | Endpoint | CLI | Purpose |
|---|---|---|---|
| GET | `/gui` | `x0x gui` | Open the embedded browser UI |
| GET | `/gui/` | — | Alias for `/gui` |
| POST | `/gui/show` | `x0x show <view> [--on <machine\|active>]` | Show a validated GUI view to the human (ADR 0083). An owner token must be the durable API token. A GUI session bearer receives a typed `403`. A rider token with `gui:show` is admitted. A rider without that scope receives HTTP 403 `reason: missing_scope`. Omit `target_machine`, or send `null` or `""`, to show on this machine. A 64-hex `MachineId` names one enrolled owner machine. `active` names the owner machine whose GUI was visible most recently. `x0x show <view> [--on <machine\|active>]` sends that value as `target_machine`. The JSON response is `{ outcome, machine_id, request_id }` and **never** carries a URL or session token. `reason` is present only for `target_needs_upgrade`. `candidates` is present only for `no_active_machine`. `navigated` means a visible GUI tab accepted the `gui.show` frame on its outbound queue (`gui=1` only while the tab is visible; the tab then sends `gui.visible`). A full queue does not accept the frame. An agent socket, a hidden tab, a tab whose session has expired, and a visible tab that cannot take the frame do not count, and the daemon opens a browser instead. A blocked sender, including this daemon's agent, is `refused`. Outcomes include `opened`, `navigated`, `invalid_view`, `disabled`, `rate_limited`, `no_display`, `refused`, `no_active_machine`, `unconfirmed`, `stale_request`, and `wrong_machine`. The untrusted-refusal cap is global. This daemon sends at most one refusal per minute for every sender that is not owner-trusted. An unenrolled same-owner machine usually sees `unconfirmed`. Config: `[gui_show] local_enabled` and `[gui_show] remote_enabled` (both default on). The daemon reads `[gui_show]` at startup and re-reads it from the file startup loaded when it serves `POST /acl/reload`. The reload response has no `gui_show` field. That route answers `422` only when an ACL plane fails. |

#### Example: local show

```bash
# Open or navigate the local GUI to the People view.
# $TOKEN is the durable owner API token, or a rider token with gui:show.
# A GUI session bearer receives a typed 403. A rider without gui:show
# receives HTTP 403 reason missing_scope.
curl -s -X POST http://127.0.0.1:12700/gui/show \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"view":"people"}'
# { "outcome": "opened", "machine_id": "<hex>", "request_id": "<hex>" }

x0x show people
x0x show groups/<group_id>/board
```

David approved rider `scopes` on 22 Oct 2026 at 22:22 BST. That ruling narrows the 22 Oct 2026 13:30 BST rule (`POST /gui/show` needs the durable owner token) for one case only. Admission is:

- A durable owner API token is admitted.
- A rider token whose stored `scopes` contain `gui:show` is admitted. `x0x show` posts this route. The response is still `{ "outcome", "machine_id", "request_id" }`. It never carries a URL or a session token.
- A rider token without `gui:show` is HTTP 403. The body has no `ok` field:

```json
{"error":"rider token is missing scope gui:show","reason":"missing_scope"}
```

- A GUI session bearer is HTTP 403. The body has no `reason` field:

```json
{"error":"/gui/show requires the durable API token (not a session token)"}
```

A rider show is attributed to that token's `sub_agent_id`. The origin banner, the block check, the rate limit, and the `gui.show` `agent_id` use that id. Stop on a rider id adds that agent to the block list. It does not write `gui_show_local_disabled`. The rider banner tells the human to remove that agent's id from `gui_show_blocked.json` and restart the daemon. The button on this machine reads "Stop shows from this rider". Other riders on this machine and this daemon's own shows continue. Stop on the daemon's own agent still turns local show off. The local banner still names `gui_show_local_disabled`.

View grammar (Rust `gui::view_route::parse`, mirrors `applyHashRoute` in the GUI): `dm/<hex>`, `groups/<hex>[/<app>]` with `<app>` in `chat|board|files|swarm|feed|wiki|web|scratch`, `scratch/<hex>` (#1094; the same view as `groups/<hex>/scratch`), or a singleton in `home|homespace|discover|people|network|presence|mls|admin|settings|constitution|about`.

`target_machine` chooses the machine that displays the view. Omit the field, or send `null` or an empty string, and this daemon shows it. Send a 64-character hex `MachineId` to show on that machine. This daemon must have an owner, and `OwnerSyncStore::is_enrolled` must be true for that machine. Otherwise the outcome is `refused` and no direct message is sent. Send `active` to choose the enrolled owner machine whose GUI reported visible activity most recently. This machine is a candidate. The daemon asks each other enrolled machine that has an authenticated agent binding and a verified `gui_show_v1` capability. An announce-only discovery entry is not a target. Gossip delivery is enough for that query. The queries run in parallel and share one 10 second budget with their replies. A reply that has already arrived counts when its gossip ACK times out. A GUI tab that is still visible counts as active even when its stored stamp is older than 15 minutes, when that socket holds a live session token. A hidden tab keeps that stamp. A session refresh does not set the stamp. Clock skew beyond 120 seconds is outcome `stale_request`. This daemon also applies its own Stop and block list before it sends: `local_enabled = false` answers `disabled`, and a blocked requesting agent answers `refused`. A rider request carries that sub-agent id as `subject`. The target names that id on the banner, using a local contact label when it has one and the short id otherwise. The envelope stays signed by the originating daemon. David approved `GuiShowRequest.subject`, the daemon-signed envelope, and the limit that an owner-trusted originator can set any `subject` within the per-machine 30-per-hour cap, on 23 Oct 2026 14:27 BST. The originating daemon appends the selected machine id to that signed payload as `target`. The receiving daemon compares `target` with its own `MachineId` before it displays. A different id is outcome `wrong_machine`, and no view opens. A change to `target` after the ADR 0050 signature fails that signature. David approved this field on 24 Oct 2026 03:07 BST. `GuiShowOutcome` and `GuiActivityBody` are `#[non_exhaustive]`. An unknown variant index fails decode and does not open a view. David approved that rule on 24 Oct 2026 03:34 BST. An expired GUI session does not refresh `last_gui_visible_at`, including a reveal that waited for a queue slot. The target refuses the show when the envelope signer is in `gui_show_blocked`, including when `via_rider` is set. A rider show spends one rate-limit token for the envelope signer and one for `subject`, and one slot of the hourly cap. Stop on a remote rider show blocks shows from that machine. It writes the envelope signer, the originating daemon, to `gui_show_blocked`. Later shows from that daemon are refused, including other riders and that daemon's own shows. The receiver cannot verify `subject`, so Stop does not block only that subject. It records the `(signer, subject)` pair and does not add `subject`. That agent's direct shows from another machine continue. The banner says "Stop blocks shows from that machine." The button reads "Stop shows from this machine". `no_active_machine` means no machine qualifies. The response then includes `candidates`, an array of hex machine ids, and the daemon sends no show. A show sent to another machine waits up to 10 seconds for that machine's result. The outcome is `unconfirmed` when that wait ends with no result, or when the send fails before a result arrives. A result that has already arrived is kept when the gossip ACK times out. There is no automatic retry. A target with no verified `gui_show_v1` capability returns outcome `refused` and `reason` `target_needs_upgrade`, and the daemon sends nothing. `[gui_show] remote_enabled` defaults to true. The daemon reads it at startup and again on `POST /acl/reload`. `false` makes that machine answer `disabled` and answer an activity query with no timestamp. A remote response carries no URL and no session token. The local rate-limit bucket is spent only when this machine displays the view. David approved this wire and API surface on 22 Oct 2026 18:31 BST.

Stop does not rewrite the daemon config file. Stop turns local show off in memory first, then writes `gui_show_local_disabled` in the data directory. If that write fails, shows are already off in this process. The WebSocket error frame reports the failure. To turn local show back on, delete `gui_show_local_disabled`. The next show, and `POST /acl/reload`, see that the marker is gone. A daemon config that already sets `local_enabled = true` does not cancel Stop, because Stop does not change that file. After the marker is gone, that config applies again. A file that sets `local_enabled = false` stays off. A file that omits the key uses the default, which is on. There is no new unblock route. Stop on this daemon's own agent does not write `gui_show_blocked.json`. A local rider Stop writes that rider id to the file. A remote rider Stop blocks shows from that machine. It writes the envelope signer, as the previous paragraph says. The opener does not inherit daemon stderr. A failed launch revokes the fresh session. The daemon queues the origin banner before it starts the platform opener. It removes that banner when the opener reports a confirmed failure (`no_display`). A queued origin banner stays until the current session token expires. That token lasts 10 minutes, and a refresh starts those 10 minutes again. That includes a hidden tab revealed later. The daemon delivers the banner when the tab sends `gui.visible` with `visible: true`. An opener that is still running at the 2 second deadline counts as `opened` and is not killed. `gui.block` has no success frame. A GUI tab whose session refresh fails sends `gui.visible` with `visible: false` and stops offering `gui=1`, so a later show opens a browser.

## Local inference gateway (`/v1`)

The daemon serves an OpenAI- and Anthropic-compatible inference surface
on its existing loopback API (milestone E3a, decision D12). The routes
are outside the CLI endpoint registry because their shapes follow
external client APIs, not x0x conventions.

| Method | Endpoint | CLI | Purpose |
|---|---|---|---|
| GET | `/v1/models` | — | OpenAI model list of the installed backend |
| POST | `/v1/chat/completions` | — | OpenAI chat completion; `"stream": true` answers server-sent events |
| POST | `/v1/messages` | — | Anthropic Messages API, translated to the same backend call |
| POST | `/v1/embeddings` | — | OpenAI embeddings |

**Off by default.** With no inference backend installed, every route
answers `503` with `error.code` `inference_disabled`. This release has
no configuration switch that installs a backend.

**Authentication.** The owner API token (durable or GUI session) as for
other routes. A rider token needs the `infer:use` scope; without it the
answer is `403` `{"error":"rider token is missing scope infer:use","reason":"missing_scope"}`.
A missing or unknown bearer is `401`.

**Errors** use the OpenAI shape
`{"error":{"message","type","code"}}`. `/v1/messages` errors also carry
the top-level `"type":"error"` that Anthropic clients read.

| Status | `code` | When |
|---|---|---|
| 400 | `invalid_json` | The body is not valid JSON for the route |
| 400 | `invalid_request` | More than 512 messages, more than 128 tools, more than 128 tool calls or tool results in one message, more than 16 stop sequences, more than 2048 embedding inputs, an empty `messages` or `input` (for `/v1/messages`, the limits also apply after translation to the chat shape, so a system prompt or tool results count as messages and a request with no text or tool content is empty), `temperature` outside 0–2, or an Anthropic content block the gateway does not translate (for example an image) |
| 413 | `body_too_large` | The body is larger than 4 MiB |
| 429 | `queue_full` | All backend slots are busy and the wait queue is full; the response has `Retry-After: 1` |
| 503 | `inference_disabled` | No backend is installed |
| 503 | `queue_timeout` | The request waited 60 seconds in the queue without a slot |
| 404 / 400 / 503 / 502 | `model_not_found` / `backend_rejected` / `backend_unavailable` / `backend_error` | The backend refused or failed |

Unknown request fields are ignored.

**Concurrency.** The backend reports how many requests it runs at once
(its slots). Further requests wait in a queue of 16. A request that
finds the queue full gets `429`.

**Streaming.** `/v1/chat/completions` sends `data: <chunk JSON>` events
and ends with `data: [DONE]`. `/v1/messages` sends Anthropic events
(`message_start`, `content_block_start`, `content_block_delta`,
`content_block_stop`, `message_delta`, `message_stop`), each as
`event: <type>` plus `data: <JSON>`. A backend failure after the stream
starts is sent as one error event, and the stream ends.

**Cancellation.** When the client disconnects, the daemon drops the
backend call and frees its slot.

**Privacy.** The daemon does not log prompt or completion text.

```bash
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:12700/v1/chat/completions \
  -H 'content-type: application/json' \
  -d '{"model":"<id from /v1/models>","messages":[{"role":"user","content":"hi"}]}'
```

## Error handling

Common status codes:

| Code | Meaning |
|---|---|
| 200 | Success |
| 201 | Created |
| 400 | Bad request |
| 403 | Forbidden |
| 404 | Not found |
| 422 | Invalid JSON body / schema mismatch |
| 500 | Internal error |
| 503 | Service temporarily unavailable |

Error bodies are `{ "ok": false, "error": <message> }`. Some responses add a
machine-readable `reason` field, for conditions that share an HTTP status but
must stay machine-separable (two distinct 409 CONFLICT conditions, say). **Where
a `reason` is present, match on `reason`; `error` is prose and its wording is
not a contract.**

The `x0x` CLI renders a reason-bearing error as
`<message> (HTTP <code>, reason: <reason>)`, and one with no `reason` as
`<message> (HTTP <code>)`. The reason-bearing responses today are the 409
`fork_quarantined` below, the 409 `recipient_not_active` on group key
sealing, and the `POST /home/seat` 409s (`adoption_pending`, `elsewhere`,
`unknown`, `ambiguous_home`).

### 409 `fork_quarantined` (ADR-0064 / ADR-0066 §5)

While this node holds a fork-quarantine marker for a group, the
membership-gated routes (`POST /groups/:id/send`, TreeKEM encrypt/decrypt, and
the `secure/encrypt`, `secure/decrypt`, `secure/reseal` family), the delegation
grant (`POST /groups/:id/delegate`, ADR-0066 §3b) and the group-scoped
task-list mutations (`POST /task-lists`, `POST /task-lists/:id/tasks`,
`PATCH /task-lists/:id/tasks/:tid`, ADR-0066 §3c) refuse with the body below —
and so does `DELETE /history?scope=group:<ID>` (ADR-0066 §3a: the purge destroys
the forensic record, while history **reads** stay open and are annotated instead
— see
[Fork quarantine on the history surface](#fork-quarantine-on-the-history-surface-adr-0066-3a)):

```json
{
  "ok": false,
  "reason": "fork_quarantined",
  "error": "group is fork-quarantined on this node: … so this operation is refused here. It clears when an owner-anchored commit advances past revision 7, or immediately with the manual clear POST /groups/:id/quarantine/clear (CLI: `x0x groups quarantine clear <GROUP_ID>` …).",
  "fork_quarantine": {
    "revision": 7,
    "observed_at_ms": 1700000000123,
    "no_anchor": false,
    "clear_with": "POST /groups/:id/quarantine/clear"
  }
}
```

`error` is a human sentence naming the condition, why the operation is refused,
and the clearing path; it branches on `no_anchor`, because a `no_anchor` marker
never auto-clears and its manual clear requires `force` plus a reason.
`fork_quarantine.clear_with` is the same remedy, machine-readable.

**`no_anchor` (ADR-0066 §2).** `true` means the group's policy has no owner
axis, so **no commit on any ancestry will ever clear the marker** — the only
exit is `POST /groups/:id/quarantine/clear` with `force: true` and a non-empty
`reason` (without `force` that endpoint answers 409 `force_required`, because
there is no owner axis to attest with). Before ADR-0066 these ordinary groups
never received a marker at all and no route refused for them; they now refuse
the same rows as owner-axis groups, from the first request after the marker
installs. Operators should expect `fork_quarantine_set` to rise after
upgrading — see the
[fork quarantine runbook](runbooks/fork-quarantine.md) §5.

**One-time compatibility break (ADR-0066 §5).** This body previously was
`{ "ok": false, "error": "fork_quarantined" }`. A client matching the literal
`error == "fork_quarantined"` must move to `reason`. HTTP 409 and `ok: false`
are unchanged. See the
[fork quarantine runbook](runbooks/fork-quarantine.md) §5 (Upgrade notes).

## CLI quick examples

```bash
x0x health
x0x status
x0x agent
x0x contacts list
x0x publish updates hello
x0x direct connect <agent_id>
x0x direct send <agent_id> hello
x0x direct send <agent_id> hello --logical-id order-42   # retry-safe identity
x0x direct send <agent_id> hello --no-durable-ack        # reach a 0.37.x peer
x0x direct send <agent_id> hello --prefer-raw-quic-if-connected false  # gossip-first (pre-v0.37 behavior)
x0x direct send <agent_id> hello --prefer-raw-quic-if-connected true --raw-quic-receive-ack-ms 4000 --stop-fallback-on-raw-error
x0x direct send --to-rider <sub_agent_id> <daemon_agent_id> hello   # owner-to-rider DM (daemon_agent_id required)
x0x direct events --backfill 20        # request up to 20 stored DM rows, then live (ADR-0023 §7)
x0x ws direct --backfill 20            # same best-effort request via the WebSocket stream URL
x0x groups create
x0x group create team-chat --display-name alice
x0x tasks create inbox team.tasks
x0x store create notes team.notes
x0x send-file <agent_id> ./notes.txt
x0x transfer-status <transfer_id>
x0x accept-file <transfer_id>
x0x reject-file <transfer_id> --reason "not now"
x0x file-requests list
x0x file-requests accept <transfer_id>
x0x file-requests decline <transfer_id>
x0x ws sessions
x0x gui
x0x gui --view dm/<agent_id>        # also groups/<group_id>[/board|files|…], people, network
```

## Diagnostics

All diagnostics endpoints require the normal local daemon bearer token and return counters/snapshots that never expose sensitive content (no ACL allow-entries, no agent secrets).

| Method | Endpoint | CLI | Purpose |
|---|---|---|---|
| GET | `/diagnostics/connectivity` | `x0x diagnostics connectivity` | ant-quic NodeStatus snapshot (UPnP/PCP/NAT-PMP port mapping, NAT, relay, mDNS, per-peer transport with a [60 s loss window](#packet-loss-window), and additive `migration` counters for `AQPM` v1 + `0x50C6` relay-to-direct migration) |
| GET | `/diagnostics/ack` | `x0x diagnostics ack` | ACK-v2 per-stage latency buckets and outcome counters |
| GET | `/diagnostics/gossip` | `x0x diagnostics gossip` | PubSub drop-detection counters (publish/deliver deltas), with the per-topic and per-peer collections [paged](#paging-of-get-diagnosticsgossip), plus Leaf/Full participation (`participation.mode`, `passthrough_refresh_runs`, C0 `relay_bytes` = non-subscribed forward excluding own publishes, `epidemic_forward_bytes` / `_msgs` = EAGER forwards of other nodes' messages, `own_publish_bytes` / `_msgs` = EAGER sends of this node's own messages on any topic, `repair_bytes` / `_msgs` = IHAVE, IWANT, anti-entropy, GRAFT, PRUNE and EAGER repair replies, `unsubscribed_refused_frames`; see [the C0 gate](380-c0-soak-gate.md) for the accuracy of the split), plus [experimental named egress meters](504-slice1-experimental.md) (`subscribed_topics`, `outbound_by_topic_named`, `egress_budget` — including live `leaf_egress_soft_bytes_per_sec` / `leaf_egress_hard_bytes_per_sec` / `leaf_egress_burst_bytes`, `auto_promoted_budget` (bool, true when auto-promotion installed the `256/512 KiB/s` `shed_normal` budget), effective `egress_budget.byte_policy`, the #1964 `egress_budget.sustained_hard_exceeded` warning object (null unless the hard budget stayed exceeded for `sustained_threshold_secs`), requested `byte_policy_requested`, and sg's `egress_budget.leaf_egress` snapshot with `shed_suppressed`), plus the first-class Leaf-egress summary (#945, ADR-0078 precondition) `leaf_egress` — `byte_policy` (the effective, sg-accepted policy), `applies_to_leaf`, `soft_exceeded` / `hard_exceeded` (EgressMeter exceed-sample counters), `subscribed_outbound_bytes_per_sec_60s`, `epidemic_forward_bytes` / `epidemic_forward_msgs` (the forward totals from `participation`), and `leaf_egress_snapshot` (the sg snapshot, with `by_topic_and_purpose` paged) — plus inbound attribution (`inbound_by_topic`, keys documented in [diagnostics.md](diagnostics.md#inbound-by-topic-counters-674)), plus `inbound_hop_local_control.{frames,bytes}` (SG hop-local control frames that `inbound_by_topic` skips) and `wave2` (saorsa-gossip Wave 2 counters, including `unsigned_control_batches_sent` / `_received`, `unsigned_control_bytes_sent` / `_received` and `v3_egress_skipped_legacy`; see [diagnostics.md](diagnostics.md#wave-2-counters-2487)), plus #2468 `wave2_negotiation` (`confirmed_wave2_sessions`, `connected_peers`, `confirmed_share`, `per_peer_available`) and `caps_churn` (`inbound` caps class, `outbound` per caps topic), plus [#1170 per-kind efficiency counters](diagnostics.md#per-kind-efficiency-counters-1170--track-e-m1) (`per_kind.current` and `per_kind.last_completed`, each with `since_ts`, `window_secs`, `kinds.<kind>.{bus_dispatched,bus_dropped,delivered,published}`, and `health.bus_pressure_kinds`; `last_completed` is null until the first rotation), plus [#288 soak instrumentation](diagnostics.md#soak-instrumentation-288): `uptime_secs`, `inner_envelope_verify.{count,failed,total_ns}`, `dispatcher.<lane>.over_100ms_count`, plus ADR 0115 `identity_authority` — `identity_announce_unauthenticated`, `activation_bundle_owner_unauthenticated`, `revocation_future_dropped`, `revocation_stranger_self_held` (#1863: held self-revocations of strangers, not published again) and `quarantine.{enabled,started_at,pending_records,pending_bundles,lapsed}`, plus #1964 `storm_control.machine_announce_v3.{forwarded,forwarded_content_change,deliver_only_rate_limited,deliver_only_not_newer,deliver_only_stale,dropped_forged,forwarded_undecodable,table_full}` (process-wide relay verdicts on `x0x.machine.announce.v3`), plus `participation.auto_promote_public` (bool, config), `participation.auto_promoted` (bool, true when currently auto-promoted), `participation.auto_promote_blocked_reason` (nullable string, `null` when not blocked; e.g. `"site_peer_lower_machine_id"` when a co-located site peer has a lower eligible `MachineId`, or a failure reason when the promoted `shed_normal` egress budget or community relay could not be installed), `participation.site_promoter_elected` (bool, true when elected as the sole auto-promoter for the local site), plus `leaf_protocol` — `capability_advertised` (bool), `active_leaf_subscribers` (usize), `attached_filter_relays` (usize), `suppressing_global_relay` (bool), `push_forwarded`, `push_send_failed`, `push_skipped_no_direct` (raw-QUIC-only pushes skipped because the Leaf had no live direct connection, #2487), `push_dropped_full`, `push_received`, `push_deduped`, `lightpush_admitted`, `lightpush_rejected`, plus [`bandwidth`](diagnostics.md#bandwidth-counters) (scheduled traffic by class, trigger and signer role), plus #2872 `group_delivery` (`mode` and the [roster delivery counters](diagnostics.md#group-delivery-counters-2872)) |
| GET | `/diagnostics/transport` | `x0x diagnostics transport` | Transport connection accounting (zombie-connection hunt, #368) |
| GET | `/diagnostics/dm` | `x0x diagnostics dm [--agent <id>]` | Bounded local per-peer digest observations plus direct-message send/receive counters, per-peer health, bounded per-recipient strict durable-send records (`durable_sends`, up to 32 recipients, each with `recipient`, `outcome`, stage timers, `budget_stage`, and, when known, `request_id` and the `/direct/send` `logical_id`), per-peer `gossip_ack_ms_recent` (total ACK wait per send of the last 16 successful durable gossip-inbox sends, telemetry only) and `gossip_ack_ms_p95` (#2378), the latest strict durable-send record of any kind including refusals (`last_durable_send`, with `recipient`, `outcome`, and stage timers), recipient ACK-publish diagnostics (`last_ack_publish_ms`, `stats.ack_publish_route_failed`), capability-advert freshness pre-check counter (`caps_advert_prefiltered_stale`, #674) |
| GET | `/diagnostics/groups` | `x0x diagnostics groups` | Per-group ingest counters, listener state, and drop buckets |
| GET | `/diagnostics/state-sync` | `x0x diagnostics state-sync` | Cumulative local counters for currently open KV stores. `stores` is keyed by local store topic and includes `requests_sent`, `request_seal_failed`, `requests_received`, `requests_answered`, `retained_pages_served`, `refused_store_full_serves` (retained-image serves refused because the holder's canonical image is already past the 16 MiB hard limit; #1970), `incoming_record_merges`, `refused_store_full_merges` (incoming group merges, delta or retained image, refused because the merged image would pass that limit; #1970), `incomplete_retained_images_pruned` (paged retained images discarded after the inflight TTL), `digest_beacons_sent` (post-convergence sealed-plane digest beacons published; #1117), `digest_beacon_divergences` (peer beacons that disagreed with local state and re-armed the bounded repair tail), `digest_beacon_wakes_deferred` (divergent peer beacons whose wake was deferred: by the gate — pair suppression, the per-author rate cap, or the per-group wake budget; #1601 — or by the image back-off for the beacon's author, including a second OR-Set-matching beacon in one back-off window; #1970, #2110; added to `digest_beacon_divergences` it gives the store's total divergence pressure), and fixed rejection buckets: `rejected_verify`, `rejected_unauthorized_request`, `rejected_unauthorized_control`, `rejected_authorization_version`, `rejected_cooldown`, `rejected_no_retained`, `rejected_other`. Verify includes malformed or unverifiable control messages of any kind; authorization-version failures may have an unknown message type. On mixed-version fleets, `rejected_verify` also rises about once per sealed sender per 30 s while an older peer skips the additive #1117 beacon variant. `incoming_record_merges` includes live main-topic records and receives on any local role, and is not tied to a state request. Counters reset on store close or process restart; snapshots are approximate and contain no keys or payloads. Each store also has a `delivery` object (`state`, `path`, `roster_members`, `admitted_connected`, `without_binding`); see [diagnostics.md](diagnostics.md#group-delivery-counters-2872). |
| GET | `/diagnostics/exec` | `x0x diagnostics exec` | Remote exec counters, warnings, active sessions, and ACL summary |
| GET | `/diagnostics/connect` | `x0x diagnostics connect` | Connect-ACL policy summary and stream allow/deny counters |
| GET | `/diagnostics/ws` | `x0x diagnostics ws` | WebSocket outbound-queue health: capacity and drop/slow-consumer-close counters |
| GET | `/diagnostics/relay` | `x0x diagnostics relay` | ADR-0035 relay-decentralization metering: advert census + inbound-dialer evidence |
| GET | `/diagnostics/history` | `x0x diagnostics history` | Durable-history writer/reaper counters (ADR-0023), including the ADR-0068 D1 quarantine-pin pair |
| GET | `/diagnostics/sidecar-quarantine` | `x0x diagnostics sidecar-quarantine` | Read-only list of the ADR 0108 §5a quarantined sidecar copies, with their sizes (D148); see [below](#get-diagnosticssidecar-quarantine) |
| GET | `/diagnostics/webhooks` | `x0x diagnostics webhooks` | Opt-in outbound webhook push status (`[[notify.webhook]]`), secret SHA-256 prefixes (never secrets), queue depth, and delivery counters (durable owner token only; riders and session tokens `403`). `events` accepts `"dm"`, `"mention"`, `"group:<group_id>"`, `"topic:<topic>"`, `"grant.data_changed"` (or `"grant"`), and `"direct_send"` (`"direct_send"` pushes fast-lane `kind: "direct_send.delivered" \| "direct_send.failed" \| "direct_send.cancelled" \| "direct_send.expired"` items with `from` set to the recipient `agent_id`, `request_id` set to the 32-hex request id, `flags: ["late"]` on late deliveries, no payload bytes, and `kind: "direct_send.resync"` with `flags: ["resync"]` if the broadcast stream lags). It also accepts `system` (every `system.*` event, so also `system.health_verdict`, `system.upgrade_state` and `system.network_resume`, not only `system.revocation_status`, plus `status`), `identity` (`identity.*`), `presence` (`presence.*`), `owner` (`owner.*`), `harness` (`harness.*` and `harness_unread_manual_wake`), `group.discovered`, `group_lifecycle` (`group.join_request`, `group.join_request.*` and the six [group lifecycle events](#group-lifecycle-events)), `call` (`call.*`), `file` (`file:*` except `file:progress`), `kv` (`kv:*`), `task` (`task:*`), `a2a` (`a2a.push` and `a2a.stream_end`, not the chunks) and `direct_request` (`direct.request` and `direct.request.*`). For these events `text` holds the event JSON, unless `body_mode` is `metadata`. When the daemon loses events before it can queue them, the sink gets an item with `flags: ["resync"]` and `kind` `broadcast.resync`, `direct_request.resync` or `dm.resync`: re-read the state you follow. Outbound `kind: "dm"` items carry optional `request_id` (32 hex) and `msg_id` (64 hex) when available |

### Paging of `GET /diagnostics/gossip`

| Query | Default | Range | Meaning |
|---|---|---|---|
| `limit` | 20 | 1 to 500; other values are clamped | Most rows returned per collection |
| `offset` | 0 | 0 and up | Rows skipped in each collection |

A `limit` or `offset` that is not a non-negative integer returns `400`.

The same window applies to each of these collections:

- `subscribed_topics`, `outbound_by_topic_named`, `inbound_by_topic`
- `egress_budget.leaf_egress.by_topic_and_purpose`, and its copy in
  `leaf_egress.leaf_egress_snapshot`
- `relay_fanout.lazy_msgs_by_topic`, `recv_pump.per_peer`
- in `pubsub_stages`: `outbound_by_topic`, `ingress_by_topic`,
  `validator.by_topic`, `zero_fanout_publishes_by_topic`, `topic_caches`,
  `peer_scores`, `peer_scores_v2`, `peer_scores_by_topic`, `suppressed_peers`,
  `suppressed_peers_by_topic` and `admission_state_by_peer`

Traffic and cache collections list the heaviest rows first. `peer_scores_v2`
lists the worst score first. The other collections are in key order.
`peer_scores_by_topic` and `suppressed_peers_by_topic` count one row per
(topic, peer) pair. All other counters are totals and are never cut.

`pubsub_stages_paging` reports what the page holds:

```json
{
  "offset": 0,
  "limit": 20,
  "total": 1855,
  "truncated": true,
  "collections": {
    "pubsub_stages.outbound_by_topic": { "total": 325, "returned": 20 }
  }
}
```

- `total` at the top is the size of the largest collection.
- `truncated` is true when a collection has rows outside this page. It is also
  true on the last page, so do not use it as a loop condition. To read all rows,
  add `limit` to `offset` until `offset >= total`.
- Use `collections.<path>.total` to count rows. Do not count the rows returned.
- Each request takes a new snapshot. A row can move between pages, so remove
  duplicates and compare the row count with `total`.

`x0x diagnostics gossip` returns the default page. It has no paging flags. Use
the HTTP endpoint to read more rows. In this repository,
`scripts/gossip_diagnostics_pages.py` reads all pages.

### Packet-loss window

Each `per_peer_transport` row of `GET /diagnostics/connectivity` has:

| Field | Type | Meaning |
|---|---|---|
| `windowed_packet_loss_rate` | number or `null` | Lost divided by sent in the window, from 0.0 to 1.0. `null` when fewer than 200 packets were sent |
| `window_sent_packets` | integer | Packets sent in the window |
| `window_lost_packets` | integer | Packets lost in the window |
| `window_secs` | integer | Longest window, always 60 |

x0xd samples each connected peer every 5 s. The first request to this endpoint
starts the sampling, so its response has no window. The window is shorter than
60 s until a minute of samples exists, and it can end up to 5 s before the
request. It restarts when the connection is replaced. A QUIC path migration
keeps the connection, so the window spans it. `packet_loss_rate` is still the
rate for the life of the connection.

The inner-envelope verification fields are independent lock-free samples.
Derived failure ratios and mean durations are approximate, especially over
low-volume intervals; see the [sampling guidance](diagnostics.md#soak-instrumentation-288).

`GET /diagnostics/history` adds two ADR-0068 D1 fields to the ADR-0023 writer and
reaper counters:

| Field | Kind | Meaning |
|---|---|---|
| `history_quarantine_pinned_scopes` | Gauge (last pass) | History scopes pinned because their group holds a live fork-quarantine marker, i.e. exempt from age and byte eviction. This is the `G` in the disk bound `[history] max_bytes × (1 + G/16)`. |
| `history_quarantine_pinned_evictions` | Cumulative | Rows evicted from **inside** a pinned scope because that scope exceeded its own ceiling (`min(4 × base, max_bytes/16)`, `base` = its `scope_limits` entry or `max_bytes/64`; 64 MiB at the 1 GiB default). Non-zero means a quarantined group is at its ceiling and shedding its oldest rows — no other scope ever pays for that overshoot. |

### `GET /diagnostics/dm`

**Compatibility-bus counters (#1964).** These cumulative `stats` fields
count every publish on the shared DM bus `x0x/dm/v1/bus`, by reason, so
an operator can see how much DM traffic still reaches the whole mesh:

| Field | Counts |
|---|---|
| `bus_fallback_publish_no_ack` | DMs this node sent that were also published on the bus because no ACK arrived on the inbox path within the fallback wait: `max(2 s, 3 × known RTT)`, at most 10 s and at most ¾ of the per-attempt budget (never below 250 ms). |
| `bus_fallback_publish_primary_failed` | DMs published on the bus at once because the inbox publish failed. |
| `bus_ack_publish_arrived_on_bus` | ACKs (v1 or v2) published on the bus because the DM arrived on the bus. |
| `bus_ack_publish_no_direct` | Durable ACKs published on the bus because no Direct path to the sender existed. |
| `bus_ack_publish_direct_failed` | Durable ACKs published on the bus because the Direct send failed or timed out. |
| `bus_ack_publish_direct_slow` | Durable ACKs published on the bus because the Direct send had not finished within 1 s. |
| `bus_ack_skipped_direct_sent` | Durable ACKs kept off the bus because the Direct send succeeded (the saving). |

A node with `skip_legacy_dm_bus = true` never publishes DMs or ACKs on the
bus and does not count them; it also drops inbound bus frames instead of
delivering or forwarding them (#2487). All fields default to 0 when absent.

**Legacy DM bus delivery-lane counters (#2467, measure only — from the 0.64 measurement plan).**
`GET /diagnostics/dm` adds a top-level `legacy_bus_delivery` object.
It records, per logical DM (sender plus request id), which lanes carried a
payload copy addressed to this node, the recipient's per-recipient gossip
inbox or the legacy bus `x0x/dm/v1/bus`, and which lane carried the copy
that completed it. It answers how many DMs were delivered only via the bus,
without changing delivery, ACK or wire behaviour, and without changing
`skip_legacy_dm_bus`.

| Field | Meaning |
|---|---|
| `settle_window_ms` | Time after a bus-lane completion during which a late inbox copy still counts (30000). |
| `payload_copies_inbox`, `payload_copies_bus` | Payload copies observed on each lane, duplicates included. |
| `completed_on_inbox`, `completed_on_bus` | Logical DMs whose completing copy arrived on each lane. |
| `bus_and_inbox` | Completed DMs for which both lanes carried a copy. |
| `bus_only_settled` | DMs completed on the bus with no inbox copy observed within the settle window. |
| `bus_only_sender_inbox_observed` | Split of `bus_only_settled`: this node has seen some payload from that sender on the inbox lane. |
| `bus_only_sender_no_inbox_observed` | Split of `bus_only_settled`: no inbox-lane payload from that sender has been seen (a proxy for a pre-inbox or legacy sender; a first-contact fallback rescue also lands here). |
| `bus_completed_unsettled` | Bus-completed DMs still inside the settle window with no inbox copy. |
| `tracked_dms`, `tracked_dm_capacity`, `entries_evicted` | DM entries held, the cap (10000), and entries dropped to stay within it. |
| `bus_completed_evicted_unsettled` | Pending bus-only entries dropped before settling; counted as settled at eviction. |
| `tracked_senders`, `senders_evicted` | Sender rows held (cap 4096) and dropped. |
| `per_peer` | Up to 256 sender rows: `sender`, `inbox_payloads`, `bus_payloads`, `max_protocol_version`, `bus_completed`, `bus_only_settled`, `no_inbox_observed`. |
| `sender_fallback_publish_no_ack`, `sender_fallback_publish_primary_failed` | The existing #1964 sender-side `stats` counters, repeated here. |

Counters are cumulative since the daemon started and settle lazily when the
tracker is read or touched.

The inbound DM stranger gate adds three `stats` counters (all default to 0 when absent):

| Field | Counts |
|---|---|
| `incoming_stranger_rate_limited` | Inbound DMs from non-exempt strangers silently dropped pre-decrypt by the dual token-bucket rate limiter (per-sender 10/min burst 5, global 120/min burst 30). |
| `incoming_queued_requests` | Inbound DMs from cert-verified non-trusted senders persisted to `dm_requests.db` pending owner approval via `/direct/requests`. |
| `incoming_queue_dropped_cap` | Inbound DMs from cert-verified non-trusted senders silently dropped without ACK because `dm_requests.db` was at its per-owner (64) or global (512) cap. |

`stats.incoming_dropped_revoked` counts every DM or ACK the inbox drops
for one of these reasons:

- the sender's agent is revoked
- a machine this cache still attributes to that sender is revoked
- the sender's attribution set overflowed and a revoked machine is also
  attributed to that sender
- the stranger revocation pin cap is full (2,048 pinned pairs, half of
  the 4,096 stranger share; a smaller share uses half of that share)
  and this sender still has a revoked pair that was dropped or could
  not be pinned

An overflowed attribution set does not by itself refuse an unattested
message. When the stranger pin cap is full, refuse unattested traffic
only from an agent who still has a revoked pair that was dropped or
could not be pinned, and count only those refusals in
`incoming_dropped_revoked`. Those records are capped at the stranger
share. A clean answer or a restart drops them. An open pin cap does not
refuse. Never evict a revoked pin. Eviction pins a revoked pair when
the cap and the per-agent limit both have room. A sender this receiver
cannot link to a revoked machine keeps its normal policy. A Trusted or Known contact, and
a protected non-contact, are not refused for the pin cap. An internal
counter for the overflow and dropped-pair refusals stays off this
response. The daemon emits a rate-limited warning for them, one
remembered sender at a time, for 256 senders. A further sender shares one
interval while every remembered interval is still open. A slot whose
interval has expired is reused. One remembered sender cannot suppress the
warning for a different remembered sender. Stranger-budget eviction is
the same kind of warning. A machine past the per-agent cap is not
recorded. A revocation of that unrecorded machine does not move
`incoming_dropped_revoked` for an unattested DM or ACK that claims a
different, clean machine, unless that sender's revoked pair was dropped
or could not be pinned while the pin cap is full.

`x0x diagnostics dm [--agent <64-hex-agent-id>]` adds `per_peer_digest` (schema 2)
to the existing DM diagnostics. Optional `?agent=<64-hex-agent-id>` selects exactly
one agent in that object; malformed IDs return HTTP 400 (CLI validation also
rejects them). Existing fields, including the unfiltered DM-health `per_peer` and
`capability_store_entries` (retained base-advert count, including stale records),
keep their meanings. Normal durable or valid session bearer authentication applies.

Without a filter, `rows` contains at most the lexicographically first 512 distinct
retained agent IDs across two separately sampled local stores. This is a bounded
listing with exact-ID inspection, **not pagination or a fleet census**. There is no
cursor. `truncated` indicates omitted retained IDs from the available samples;
false does not prove completeness when a store is unavailable. Exact filtering can
inspect an ID beyond this default bound and sets `truncated` false for that selection.
`totals.capability` counts distinct agents (base and extension coalesced), fresh and
expired-retained base records, and present/fresh/expired-retained extension records.
`totals.relay` counts distinct agents and fresh/expired-retained baselines. These are
per-store counts, not an exact cross-store union total. Collection uses bounded
auxiliary memory but scans retained entries in O(n) time; it does not cap, prune,
refresh or insert into either store. The capability scan holds the same cache mutex
used by the DM send path while examining retained entries.

Each row contains:

- `agent_id`, `capability_record_state` and `relay_record_state`: `retained`,
  `absent_unknown_history` or `unavailable`. Exact selection of an absent ID returns
  a row with explicit unknown-history states. Absence does not mean never observed,
  legacy support or lack of capability: pruning, eviction and restart erase history.
- `base_advert`: actual cached `digest_support`, stored `machine_id`,
  `source: "advert"`, `advert_created_unix_ms`, `expires_in_ms` (saturating local
  monotonic duration) and `state`. Here `advert` names the base-cache component,
  not its ingress provenance: card imports can also populate this cache. Despite
  the field name, `advert_created_unix_ms` is the stored creation/order timestamp:
  signed sender time for adverts, local import time for the daemon's card-import
  path. The cache retains no discriminator, so diagnostics cannot identify which
  clock provenance applies to a row. This cached bit may come from a legacy v2
  advert or stay true after a merged extension expires. It is not recomputed by
  diagnostics.
- `digest_extension`: its own stored `digest_support`, extension-sourced
  `machine_id`, `source: "extension"`, sender-signed `created_at_unix_ms`,
  `expires_in_ms`, `state`, and `machine_matches_base` (null with no base, false
  for an actual mismatch). Extension-only and mismatched records remain visible.
  Base and extension are fresh at their exact expiry instant, expired-retained
  only after it. Missing records are null; expired-retained means still stored.
- `v2_observed`: retained baseline `age_ms` from the local monotonic clock and
  `state` (fresh strictly before the baseline TTL, expired-retained at equality).
  This is agent-keyed, not machine-keyed. Ages are not UTC timestamps and cannot
  be compared across restarts.
- `fresh_forward_downgrade_baseline`: true only for an available, fresh relay
  baseline; false for an available absent/expired baseline; null if unavailable.
  This is only the conditional baseline check on the forward arm, after earlier
  enabled/signature/freshness/contact/block gates and subject to later resource
  limits. It is not an overall forwarding decision and does not apply to local delivery.

`store_state_capability` and `store_state_relay` are independently `available` or
`unavailable`. Poisoned locks are not recovered: the affected store contributes no
rows and its totals are null, not zero. Missing row components remain null. Locks
are released before wire serialization; the two samples are not an atomic view.
This diagnostic supplies no transition-policy, fleet-coverage or end-to-end acceptance claim.

### `GET /diagnostics/groups`

Per-group counters for the public-message ingest pipeline and the sender-side write-policy gate. Each row in `groups` corresponds to a locally-known group.

Key counter fields (flattened into each group row):

| Field | Side | Meaning |
|---|---|---|
| `messages_dropped_write_policy_violation` | Receiver | Inbound public messages rejected by the ingest pipeline for write-policy reasons (e.g. `MembersOnly` author not in `members_v2`). The canary for the join-roster-propagation regression: a spike here on the owner side after a joiner posts means `members_v2` is stale. |
| `sends_rejected_write_policy` | Sender | Outgoing sends from this daemon rejected locally by a members-only write-access policy. A non-zero value means this daemon is absent from its own roster copy. Tracked separately so operators can distinguish "I cannot see joiners" from "I am missing from my own roster". |
| `task_deltas_quarantine_buffered` | Receiver | ADR-0068 D2: inbound peer task-CRDT deltas HELD (not applied) because this group's fork-quarantine marker is live. The CRDT state stays byte-identical while this climbs, from the first delta that observes the marker — the live admission path is not roster-pinned, so at most one already-admitted delta per listener can still merge just after the marker installs (accepted residual, see the runbook). Held deltas apply in arrival order once the marker clears. |
| `task_deltas_quarantine_dropped` | Receiver | ADR-0068 D2: held task deltas dropped because the per-list bound (1024 deltas / 1 MiB) was reached — oldest first. Not silent loss (merges are idempotent and anti-entropy refills after the clear), but a climbing value means the quarantine is outlasting the buffer. |
| `task_deltas_quarantine_applied` | Receiver | ADR-0068 D2: held task deltas applied, in arrival order, after the marker cleared. |
| `task_deltas_seal_rejected` | Receiver | #895: task deltas refused on a group-scoped list — plaintext on an encrypted group (un-upgraded or non-member sender), a sealed record that cannot be opened with the group's current key, or a sealed author that is not the gossip sender. Never merged. |
| `join_outcome_history` | Joiner | The last 8 terminal outcomes of this daemon's join attempts for the group, oldest first: `{outcome, reason, finished_at_ms}`, as `join-status` reported each one. A new attempt clears the `join-status` outcome; it does not clear this history. In memory only. **Omitted from the row while empty.** |
| `invites_refused_reasons` | Joiner / inviter | `{"<reason>": count}` map of signed-invite refusals for this group, keyed by the typed reason. Joiner-side (`POST /groups/join`): `invite_unsigned`, `invite_signature_invalid`, `inviter_key_mismatch`, `inviter_key_revoked`, `invite_owner_countersignature_missing`, `invite_owner_countersignature_invalid`, `reseat_invite_outside_staging`, `invite_malformed`, plus the base/addressing/mode-matrix refusals the join route answers with 409. Inviter-side: `invite_not_addressed_to_joiner` when an addressed invite's `MemberJoined` arrives from a different agent (the secret is not consumed). **Omitted from the row while empty.** |

### `GET /diagnostics/connect`

Connect-ACL policy summary, stream allow/deny counters, and background online-peer reconnector counters. Stream counters read `0` until the T4 forwarder (issue #132) is wired.

```json
{
  "streams_allowed": 0,
  "streams_denied": 0,
  "denial_breakdown": {},
  "acl_summary": {
    "enabled": false,
    "loaded_from": "/usr/local/etc/x0x/connect-acl.toml",
    "loaded_at_unix_ms": 0,
    "allow_entry_count": 0,
    "target_entry_count": 0,
    "disabled_reason": "acl_missing"
  },
  "acl_warnings": [],
  "reconnect": {
    "attempts": 0,
    "successes": 0,
    "failures": 0,
    "path_used": {
      "attempted": {
        "direct": 0,
        "coordinated": 0
      },
      "established": {
        "direct": 0,
        "hole_punch": 0,
        "relay": 0,
        "coordinated": 0
      }
    },
    "peers_tracked": 0,
    "in_flight": 0,
    "bounded_redial": {
      "attempts": 0,
      "successes": 0,
      "superseded": 0
    }
  }
}
```

`acl_warnings` lists advisory findings about the ACL in force (wide owner ranges, targets that include this daemon's own ports, unsafe file permissions or symlinks). `acl_summary.loaded_from` shows the home directory as `~`.

The `reconnect` block reports bounded background reconnector activity for transport-dropped contacts and recent outbound DM peers, plus immediate post-disconnect bounded redial counters:

| Field | Meaning |
|---|---|
| `attempts` | Total outbound redial attempts started (`path_used.attempted.direct + path_used.attempted.coordinated`). |
| `successes` | Total redial attempts that established a connection (`path_used.established.*` sum). |
| `failures` | Total redial attempts that failed, timed out, or terminated abnormally. |
| `path_used.attempted` | Attempt counts by chosen outbound strategy (`direct` or `coordinated`). |
| `path_used.established` | Success counts by established transport path (`direct`, `hole_punch`, `relay`, or `coordinated`). |
| `peers_tracked` | Disconnected peers currently tracked in the backoff table. |
| `in_flight` | Redial attempts currently executing. |
| `bounded_redial.attempts` | Total outbound dials started by the immediate post-disconnect bounded redial (`schedule_reconnect`). Does not add to `reconnect.attempts`. |
| `bounded_redial.successes` | Total bounded-redial dials that returned a connection to the target peer. A bootstrap-cache dial also returns one when the peer is already connected. Does not add to `reconnect.successes`. |
| `bounded_redial.superseded` | Total bounded-redial dials stopped before they returned: a one-sided repair claimed the peer, the peer connected (by this dial or by another path) and the redial task was aborted, or the daemon shut down. These dials count as neither a success nor a failure. |

See `docs/connect-acl.md` for full documentation including the `denial_breakdown` key reference.

### `GET /diagnostics/sidecar-quarantine`

Read-only. The route lists each ADR 0108 §5a quarantined sidecar copy and
its size (D148). It looks for copies of these sidecar files:

- `revocation-evictions.evs`, `revocation-evictions.evh` and
  `revocation-evictions.rdc` in the data directory.
- `treekem/*.evjournal` and `treekem/*.orcpend`.
- `group-recovery/*.grecov`.

```json
{
  "copies": [
    {
      "sidecar": "g1.evjournal",
      "file": "g1.evjournal.q-<txid>-<hash>.pending",
      "path": "treekem/g1.evjournal.q-<txid>-<hash>.pending",
      "txid": "00112233445566778899aabbccddeeff",
      "state": "pending",
      "size": 17
    }
  ],
  "count": 1,
  "total_bytes": 17,
  "scan_errors": []
}
```

| Field | Meaning |
|---|---|
| `copies[].sidecar` | The live sidecar file that the copy was moved aside from. |
| `copies[].file` | The file name of the copy. |
| `copies[].path` | The path of the copy, relative to the data directory. |
| `copies[].txid` | The §5a transaction ID, as 32 hexadecimal characters. |
| `copies[].state` | `pending` (§5a step 1) or `history` (§5a step 5). |
| `copies[].size` | The size in bytes. `null` when the file metadata cannot be read. |
| `count` | The number of copies. |
| `total_bytes` | The sum of the known copy sizes. |
| `scan_errors[]` | Each directory that could not be listed: `dir` (`.` is the data directory) and `error`. Copies found before the error stay in `copies`. |

The route does not follow symbolic links and does not list them. A missing
directory is not an error; it has no copies. The daemon never deletes these
copies automatically (D148).


## Tailnet port-forwarding (#132)

Local `ssh -L`-style port forwarding over x0x byte-streams. The forwarder runs only when a connect ACL is loaded (see `docs/connect-acl.md`); a peer's inbound forward is gated by the connect ACL + the key lifecycle before any local `TcpStream::connect`. Phase 1 targets are loopback-only numeric IPs.

| Method | Endpoint | CLI | Purpose |
|---|---|---|---|
| POST | `/forwards` | `x0x forward add [--ephemeral]` | Register a local loopback listener that tunnels to a peer's loopback service (persisted unless `--ephemeral`; **durable-owner** in every case) |
| GET | `/forwards` | `x0x forward list` | List registered forwards, including persisted forwards that are down |
| DELETE | `/forwards/:local_addr` | `x0x forward rm <local_addr>` | Tear down a forward by its local bind address and delete its persisted record (**durable-owner**) |
| GET | `/streams` | `x0x streams` | Active forward-stream count, `connect_failed`, `machine_mismatch`, `socks_denied`, `socks_auth_failures`, and the connect-ACL snapshot |

`socks_denied` counts SOCKS CONNECT replies of `0x02` (the peer connect gate denied the target). The field is `0` when the SOCKS listener is off.

`socks_auth_failures` counts SOCKS sessions refused before CONNECT: a wrong or malformed RFC 1929 login, or a method offer without username/password (`0xFF`). Each failure also logs a warning. The field is `0` when the SOCKS listener is off.

### Loopback SOCKS5 listener

The `[socks]` table is daemon config. It is not a connect-ACL entry. Full rules are in [Daemon SOCKS listener](connect-acl.md#daemon-socks-listener).

```toml
[socks]
listen = "127.0.0.1:1080"
```

`listen` must be a loopback address (`127.0.0.0/8` or `::1`). The config loader and the listener both refuse any other address. The listener stays off until `listen` is set.

Clients must use RFC 1929 username/password. The password is the daemon API token. The username is ignored. `NO AUTH` is refused with `0xFF`. A wrong token, or an empty or absent token, is refused before any ForwardV2 stream opens.

CONNECT is the only command. The target is `<64-hex-agent-id>.x0x:port`. A peer connect-gate denial is SOCKS `0x02`, and that target receives zero bytes.

Owner connect-ACL entries may list an inclusive loopback port range. Pair and grant targets stay exact host:port. See [docs/connect-acl.md](connect-acl.md).

In the Rust API, `ConnectOwnerEntry.targets` is `Vec<OwnerTarget>` (exact address or inclusive port range). Pair `ConnectAllowEntry.targets` stays `Vec<SocketAddr>`. David approved this break on 20 Oct 2026 at 18:50 BST. The public module is `x0x::socks`.

### `POST /forwards` request body

```json
{
  "local_addr": "127.0.0.1:8022",
  "peer_agent": "<peer agent id hex, or a name>",
  "target_host": "127.0.0.1",
  "target_port": 22,
  "ephemeral": false
}
```

`POST /forwards` and `DELETE /forwards/:local_addr` require the durable owner API token (**durable-owner**). David ruled this for `DELETE /forwards/:local_addr` on 20 Oct 2026 at 17:54 BST: a session token or a rider token receives a typed `403`, the same rule as `POST /forwards`. That includes a plain hex `peer_agent` that writes no name or pin, and a delete of an ephemeral forward. This is a breaking change from earlier behaviour, where a session token could register a hex-only forward and could delete any forward.

`local_addr` must be loopback. `target_host` must be a numeric loopback IP (no DNS). `POST /forwards` returns `409` when connect is disabled (no ACL loaded). `DELETE /forwards/:local_addr` still removes a saved record in that state and returns `404` when the address is not saved. No running forwarder is required. The peer denies (and the local TCP closes) if its connect ACL does not allow the `(agent, machine, target)` triple.

`peer_agent` also accepts a name (`studio.me`, `agent:studio.bob`, `machine:box.me`; see [Names](#names-adr-0074)). The name is resolved locally, and pinned the first time it is used. A machine name opens streams to the one agent that machine's daemon announces. The response carries the canonical `name`, its `kind`, `pinned_machine_id` and `persistent`. Name errors use the codes listed under Names.

**Tunnel limits.** By default a tunnel (forward or SOCKS) has no time limit. Two `[forward]` daemon config keys turn limits on: `idle_timeout_secs` resets a tunnel after that many seconds with no bytes in either direction, and `max_lifetime_secs` resets it that many seconds after it opened. `0` or an absent key is off. A reset ends only that connection; the forward stays registered and accepts new ones. With an idle limit, set a shorter keepalive on sessions that can sit idle. Each daemon applies its own limits to the tunnels it opens and accepts. Each direction allows 256 concurrent streams in all and 32 per peer. An inbound stream counts toward these caps once the connect gate has allowed it; streams still before the gate are capped at 32 per peer.

**Machine binding (ADR-0074 §1).** A forward with a pinned machine (every machine-name forward and every persistent forward) checks, on every stream, that the stream reached that `MachineId` before any forward-header byte is sent. On a mismatch (the agent moved, or discovery changed) the stream is reset with zero header bytes, the local TCP connection closes, and `GET /streams` `machine_mismatch` counts it.

**Persistence (ADR-0074 §2).** Forwards persist by default in `<data_dir>/forwards.json` (versioned JSON, unknown fields rejected, mode `0600`, written durably). `"ephemeral": true` (`x0x forward add --ephemeral`) keeps a forward in memory only. A persistent forward records `{id, local_addr, name?, kind, pinned_agent_id, pinned_machine_id, target_host, target_port}`, where `id` is the bound `local_addr`. For an agent or hex target, the pinned machine is the machine the agent is bound to when the forward is added; if that is not known yet, a persistent add returns `409` `machine_unknown` (retry once the peer is discovered, or add it as ephemeral). A persistent add returns `503` `forward_store` when `forwards.json` is unreadable or cannot be written, and `409` `forward_store_full` at 1024 forwards. An unreadable file does not block an ephemeral add, and it does not block deletion of a live ephemeral forward. Deleting a persistent forward still returns `503` `forward_store` until the file can be updated. The corrupt file is never overwritten.

At daemon start each persisted forward is re-bound. A named forward is first re-resolved through the name store, where its pin applies, and comes up only if the name still denotes exactly its pinned agent (and, for a machine name, its pinned machine). Otherwise it stays down and is never retargeted: `GET /forwards` lists it with `enabled: false` and an `error` starting with a code — `name_changed` (the name now resolves to another key; delete and re-add the forward to re-pin), a name error code such as `unknown_name`, or `bind_failed` (the port is busy). Startup never waits for these forwards.

Restore failures are either permanent or transient:

- A permanent failure (`name_changed`, invalid or reserved names, ambiguous kind, or an unsupported target kind) is never retried during this daemon run. Check the reported reason, correct the target or name if needed, then delete and re-add the forward to accept its ids and restore it. A later name change back to the saved ids does not clear this failure.
- A transient failure (an unknown name, an unverified owner, ambiguous name candidates, a name-store failure, or `bind_failed`) gets five retries after the initial attempt. A machine name that reaches its pinned machine while that machine's agent is not rediscovered yet (usual right after a restart) is an unknown name, so it retries; only a different agent or machine id is `name_changed`. The delays are 10, 20, 40, 80 and 160 seconds. After the fifth retry, the daemon retries every 10 minutes indefinitely, until the forward listens, the owner deletes it, or a retry finds a permanent failure. A peer discovered much later can therefore recover without owner action. Every attempt still checks the saved ids; a retry never retargets the forward.

The retry schedule is per forward and held only in memory. A committed owner add or delete resets it. A daemon restart starts a new schedule. The background restore task stays active while any transient forward is down, and stops when no retry remains (or the daemon shuts down).

An unreadable `forwards.json` restores nothing, is never overwritten, and is reported as `store_error` in `GET /forwards`. When connect is disabled (no ACL loaded) the file is kept and nothing is restored. `GET /forwards` still lists each saved record, with `enabled` false and `error` `connect_disabled: connect forwarding is disabled (no connect ACL loaded)`. `DELETE /forwards/:local_addr` still removes the saved record. No forwarder is required. A persistent add whose record would not load back (for example a non-loopback `target_host`) is refused with `400` `invalid_forward` before the port is bound.

`GET /forwards` returns:

```json
{
  "forwards": [
    {
      "local_addr": "127.0.0.1:8022",
      "peer_agent": "<hex>",
      "target_host": "::1",
      "target_port": 22,
      "name": "machine:box.me",
      "kind": "machine",
      "pinned_machine_id": "<hex>",
      "persistent": true,
      "enabled": true,
      "error": null
    }
  ],
  "store_error": null
}
```

## Names (ADR-0074)

These are local names for agents and machines: `[agent:|machine:]<label>.<owner>`. Labels are lowercase DNS labels (`[a-z0-9-]`, 1–63 characters, no leading or trailing `-`). `me`, `agent` and `machine` are reserved. A 64-character hex agent id stays valid wherever a name is accepted.

- **Owner label.** `me` is this install's owner. Any other owner label is a local petname for a `UserId`, never a network claim. A petname is bound in one of three ways:
  - importing a signed agent card that carries `user_id` and `owner_name`. The `owner_name` becomes a DNS label, so "Bob Smith" becomes `bob-smith`, and the import response reports `owner_label`. A signed card binds that label only when the contact is Known or Trusted and that user has no petname yet. Unknown and Blocked stay unbound: `owner_label` is null and the name store is unchanged. `POST /names/owners` still binds a label explicitly.
  - receiving a v2 (names-carrying) `ShareGrant` (ADR 0079; see **Grant-carried name defaults** below).
  - `POST /names/owners`.

  A petname is frozen at first bind. Binding it to another key returns `409` `pin_mismatch` until the label is removed.
- **Agent label.** This is the announced self-name, mapped to a label the same way. It resolves only to an agent whose valid, unexpired, unrevoked `AgentCertificate` chains to the owner.
- **Machine label, own machines (`me`).** This is the ADR-0036 `machine_name` synced across your devices. It resolves only for a machine with a current ADR-0041 `OwnerEnrollment` by you.
- **Machine label, shared machines.** You label these yourself with `POST /names/machines`. They resolve only while the machine hosts a certified agent of an active, unrevoked `ShareGrant` you received from that owner.
- **Pinned at first use.** The first successful resolution records the id the name resolved to. A later resolution to a different id returns `409` `pin_mismatch`, and the pin is never rewritten. A bare name that matches both an agent and a machine returns `409` `ambiguous_kind`, even when a pin already exists. Retry with `agent:` or `machine:`. `pin_mismatch` is returned only when the single remaining candidate's kind differs from the existing pin, and that call does not write a second pin. To re-pin on purpose, delete the pin.

Resolution is local and makes no network query. It adds no trust: every identity, contact and connect-ACL gate still applies. All `/names` routes need the durable API token. Session and rider tokens get `403`. Names persist in `<data_dir>/names.json` (versioned JSON, mode `0600`). If that file is unreadable, every name operation fails with `503` `name_store`, but hex ids keep working.

| Method | Endpoint | CLI | Purpose |
|---|---|---|---|
| GET | `/names` | `x0x names list` | Owner petnames and pins |
| POST | `/names/resolve` | `x0x names resolve <NAME>` | Resolve a name; pins it at first use |
| POST | `/names/owners` | `x0x names owner add <LABEL> <USER_ID>` | Bind an owner petname |
| DELETE | `/names/owners/:label` | `x0x names owner rm <LABEL>` | Remove a petname and every pin under it |
| POST | `/names/machines` | `x0x names machine label <NAME> <MACHINE_ID>` | Label a shared machine (`machine:<label>.<owner>`) |
| DELETE | `/names/pins/:name` | `x0x names unpin <NAME>` | Drop a pin (e.g. `agent:studio.bob`) |
| POST | `/names/accept` | `x0x names accept <LABEL>` | Apply a pending grant-names suggestion (ADR 0079) |
| DELETE | `/names/suggestions/:label` | `x0x names dismiss <LABEL>` | Drop a pending grant-names suggestion |

### Grant-carried name defaults (ADR 0079)

A grant owner's daemon can wrap a `ShareGrant` in a v2 envelope
(`x0x-sharegrant-v2\0`): the unchanged v1 grant, a names section
(`owner_name` and the `machine_name` of each machine that hosts a granted
agent), and a second signature by the owner **user** key over the names and
the SHA-256 of the grant's signed bytes. The names cannot be moved to
another grant or attributed to another user. Names are never broadcast:
they travel only inside the end-to-end encrypted grant DM. The daemon
advertises ADR 0093 application bit 14, `share_grant_names_v1`, for this
route; a sender uses the v2 envelope only toward a grantee whose current
verified advert sets bit 14, and sends the unchanged v1 payload otherwise.
An encoded v2 envelope after the prefix is at most 48 KiB (the v1 grant
limit is 32 KiB). The names section carries at most 64 machines, and each
name is at most 128 bytes (the ADR-0036 profile rule). A larger or
non-canonical envelope is refused whole.

The receiver verifies the grant by the v1 rules and the names signature
under the grant's owner key; a failure of either refuses the whole envelope
(nothing stored, ACK withheld). The grant itself is stored exactly as a v1
delivery, so v1 and v2 copies of one grant are an idempotent duplicate.
The names become ADR-0074 §1 defaults in the local name store:

- When the grant's owner is a **Known or Trusted** contact, an unbound
  owner gets the petname derived from `owner_name` (source `grant`). A
  listed machine with no label under that owner gets a machine pin only
  when this daemon has verified hosting evidence for it: a discovered agent
  of the grant whose certificate chains to the owner and whose
  authenticated machine is that machine, with nothing revoked. This is the
  evidence a manual shared-machine label needs. A machine without that
  evidence is kept in the owner's pending suggestion and is not pinned.
  Defaults never rebind: a label already bound to another key or machine,
  or a later grant carrying a different name for the owner or for a
  machine that already has a label under that owner, is reported as a
  `default_conflict` (`conflicts` in `GET /names`: `kind` `owner` or
  `machine`, `case` `label_taken` or `name_changed`, `label`, `held`,
  `offered`, `offered_name`) and not applied. For `name_changed`, `label`
  and `held` are the label in force and `offered` is the label derived
  from the new name. Only the local owner rebinds, by removing the label
  first.
- A **stranger's** grant yields only a pending suggestion (`suggestions` in
  `GET /names`). `POST /names/accept {"label": …}` applies it (and removes
  it); `DELETE /names/suggestions/:label` drops it.
- When a label is bound to an owner (by a grant default or
  `POST /names/owners`), a pending suggestion that another owner left under
  that label is dropped: it can no longer be accepted.
- One owner holds at most one pending suggestion; a later one from the same
  owner replaces it. One owner holds at most 16 `default_conflict` reports;
  a further report drops that owner's oldest. The tables hold at most 256
  entries each.
- If `names.json` failed to load, the grant is still stored and ACKed, and
  its names are skipped (a retry cannot succeed until the file is repaired).
  A failed name-store write withholds the ACK, and the sender's retry
  applies the names.

A machine label recorded from a grant resolves only while the ADR-0074
shared-machine rule holds: the machine must currently host a certified
agent of an active, unrevoked grant from that owner.

`POST /names/resolve` takes `{"name": "studio.me"}` and returns:

```json
{
  "ok": true,
  "name": "agent:studio.me",
  "kind": "agent",
  "owner_user_id": "<hex>",
  "agent_id": "<hex>",
  "machine_id": null,
  "newly_pinned": true
}
```

For a machine name, `machine_id` is the machine. `agent_id` is the one agent that a stream to that machine would open to, or `null` when no single agent qualifies. For a shared machine, only a granted agent can qualify.

Refusals are `{"ok": false, "error", "code"}`:

| Code | Status | Meaning |
|---|---|---|
| `invalid_name` | 400 | Outside the grammar |
| `reserved_label` | 400 | `me`/`agent`/`machine` used as a label |
| `machine_target_unsupported` | 400 | A machine name where the caller asked for an agent only |
| `unknown_name` | 404 | Unbound owner label, or nothing carries the name (for a forward to a machine name: no single agent is announced on that machine) |
| `unverified_owner` | 422 | The name is claimed only without a valid certificate chain, enrollment or grant |
| `ambiguous_name` | 409 | Two candidates of one kind. `candidates` lists their hex ids |
| `ambiguous_kind` | 409 | A bare label names both an agent and a machine, even when a pin exists. Retry with `agent:` or `machine:` |
| `pin_mismatch` | 409 | The name is pinned to another key. The body carries `pinned` and `current` |
| `name_store` | 503 | `names.json` is unreadable (fail closed) |

See also: [docs/api.md](api.md), [troubleshooting.md](troubleshooting.md), [patterns.md](patterns.md)
