# Diagnostics

> Back to [SKILL.md](https://github.com/saorsa-labs/x0x/blob/main/SKILL.md)

## Fleet CPU metrics

On multi-daemon bootstrap hosts, co-tenant `%CPU` is **not** a valid acceptance
metric. See [runbooks/fleet-cpu-metrics.md](runbooks/fleet-cpu-metrics.md)
(issue [#656](https://github.com/saorsa-labs/x0x/issues/656); envelope fix:
[saorsa-gossip#76](https://github.com/saorsa-labs/saorsa-gossip/issues/76)).

## Health Check

```bash
curl http://127.0.0.1:12700/health
# {"ok":true,"status":"healthy","version":"<current_version>","peers":4,"send_ready_peers":4,"uptime_secs":300,"unsigned_group_cards_refused":0}
```

## Rich Status

```bash
curl http://127.0.0.1:12700/status
# {
#   "ok": true,
#   "status": "connected",        // connected | connecting | isolated | degraded
#   "version": "<current_version>",
#   "uptime_secs": 300,
#   "api_address": "127.0.0.1:12700",
#   "external_addrs": ["203.0.113.5:5483"],
#   "agent_id": "8a3f...",
#   "peers": 4,
#   "send_ready_peers": 4,
#   "warnings": []
# }
```

## Network Details

```bash
curl http://127.0.0.1:12700/network/status
# NAT type, external addresses, direct/relayed connection counts,
# hole punch success rate, relay/coordinator state, RTT
```

## Doctor (Pre-flight Diagnostics)

Human-friendly CLI path:

```bash
x0x doctor
```

Daemon-native path:

```bash
x0xd doctor
# x0xd doctor
# -----------
# PASS  binary: /home/user/.local/bin/x0xd
# PASS  x0xd found on PATH
# PASS  configuration loaded
# PASS  daemon reachable at 127.0.0.1:12700
# PASS  /health ok=true
# PASS  /agent returned agent_id
# PASS  /status connectivity: connected
# -----------
# PASS  all checks passed
```

While `/health` reports `healthy` with `0` peers or `0` send-ready peers
(normal for about the first minute after a start or restart), `x0x doctor` (and
`x0xd service doctor`) reports `connectivity` as `warn` with a `warming up: ...`
detail. Top-level `ok` stays `true`, the exit code stays `0`, and the JSON keys
(`connectivity.{status,detail,evidence}`) are unchanged; a `/health` body without
those fields stays `ok`. After 120 s without a send-ready peer, `/health` itself
reports `degraded`. `x0xd doctor` (the daemon-native check) is unchanged.

Diagnostic bundle (owner-local):

```bash
x0x doctor --bundle           # writes x0x-doctor-bundle-<unix-secs>.json
x0x doctor --bundle PATH      # writes PATH, which must not exist yet
```

One JSON file: an envelope (`schema`, `version`, `created_unix`,
`generator`), the redacted `/health` body (fetched as
`GET /health?detail=redacted`) and the doctor checks
(`connectivity`, `key_health`, `store_integrity`, `upgrade`, `supervisor`, `secret_files`). The file
is always created fresh (mode 0600 on unix); an existing file or a
symlink at the path is refused. The `doctor` section still carries agent, machine and
user ids and versions, so it is owner-local only: slice 2 of #1354 must
redact those fields before anything is sent. No keys, tokens or message
content enter the file. See
[docs/api-reference.md](api-reference.md) (#1354).

## WebSocket outbound-queue health (WS1.1 / #122)

```bash
curl http://127.0.0.1:12700/diagnostics/ws
# {
#   "ok": true,
#   "ws_outbound_capacity": 1024,
#   "ws_outbound_dropped": 0,
#   "ws_slow_consumer_closes": 0
# }
```

Each WebSocket session has a **bounded** outbound queue (`ws_outbound_capacity`, default `1024`).
Two feeder policies are distinguished when the queue fills:

- **`ws_outbound_dropped`** — topic/control/error frames dropped on a full queue, and
  request and `file:progress` frames dropped when only 64 slots are free. The session stays
  alive. Topic data is re-obtainable via gossip, and a dropped request frame sends a `resync`.
- **`ws_slow_consumer_closes`** — sessions closed with WebSocket close code `1013`
  ("try again later"). A full queue on the direct-message or keepalive feeder means the
  client reader is stalled; the daemon fails loud (closes the session) rather than
  silently dropping DMs. Counted at most once per session. The keepalive pinger (30 s)
  is the reliable detector: a stalled reader is closed within ~one keepalive interval.

A persistently rising `ws_outbound_dropped` (without a corresponding `ws_slow_consumer_closes`)
points to a client that reads topic frames slowly but never fully stalls; investigate the
client. Any non-zero `ws_slow_consumer_closes` indicates a client that stopped reading entirely.

`GET /ws/sessions` (unchanged) lists active sessions and shared topic subscriptions.

## Durable send stage timers (#336 phase 1, #2315)

```bash
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:12700/diagnostics/dm
# {
#   "ok": true,
#   "stats": { ... },
#   "durable_sends": [
#     {
#       "recipient": "010c4d52...",
#       "outcome": "timeout:ack_timeout",
#       "strict_gate_ms": 12,
#       "publish_ms": 45,
#       "ack_wait_ms": 8000,
#       "elapsed_ms": 8057,
#       "budget_stage": "ack_wait_ms"
#     },
#     {
#       "recipient": "a9f012bc...",
#       "outcome": "refusal:409:recipient_ack_semantics_unavailable",
#       "strict_gate_ms": 3001,
#       "publish_ms": 0,
#       "ack_wait_ms": 0,
#       "elapsed_ms": 3001,
#       "budget_stage": "strict_gate_ms"
#     }
#   ],
#   "last_durable_send": {
#     "recipient": "a9f012bc...",
#     "outcome": "refusal:409:recipient_ack_semantics_unavailable",
#     "strict_gate_ms": 3001,
#     "publish_ms": 0,
#     "ack_wait_ms": 0,
#     "elapsed_ms": 3001,
#     "budget_stage": "strict_gate_ms"
#   },
#   "last_ack_publish_ms": 12
# }
```

`durable_sends` holds up to 32 recent strict durable-send records, one per
recipient, ordered from oldest to newest. Each new strict send to the same
recipient replaces that recipient's earlier entry. `last_durable_send` is the
latest record of any kind across all recipients — including successes, timeouts,
gate refusals (such as 403/404/409/413 early returns), and other errors — and
is omitted until a strict send runs.

Each record carries `recipient` (hex agent id), `outcome`, the three stage
timers (`strict_gate_ms`, `publish_ms`, `ack_wait_ms`), `elapsed_ms`, and
`budget_stage`. The three named stages partition `elapsed_ms` (daemon-side wall
time), and `budget_stage` names the largest of the three. A record also has
`request_id` (32 hex) when the request id is known, and `logical_id` when the
send came through `POST /direct/send` (the caller's id or the daemon's `auto:`
id, #2378). Use them to find a lost id for `GET /direct/receipts/:logical_id`.
`outcome` uses one of four forms:

| `outcome` | Meaning |
|---|---|
| `ok` | Durable send succeeded with an application ACK. |
| `timeout:<reason>` | Send timed out, with `<reason>` one of `advert_expired`, `no_live_path`, `ack_timeout`, or `deadline`. Since #2378 a send that published and waited for its ACK (`ack_wait_ms > 0`) reads `ack_timeout`; `no_live_path` means nothing was published and no live direct path existed. |
| `refusal:<status>:<code>` | Send was refused before delivery (for example `refusal:403:recipient_machine_revoked`, `refusal:403:recipient_pairing_denied`, `refusal:404:recipient_key_unavailable`, `refusal:409:recipient_ack_semantics_unavailable`, `refusal:409:recipient_capability_pending`, `refusal:409:recipient_capability_unavailable`, `refusal:409:recipient_upgrade_required`, `refusal:409:recipient_key_invalid`, `refusal:409:idempotency_conflict`, `refusal:413:payload_too_large`). |
| `error:<code>` | Send failed with another `DmError` (for example `error:publish_failed`, `error:peer_likely_offline`, `error:envelope_construction`, `error:recipient_undiscovered`). |

A send-timeout **504** from `POST /direct/send` carries this send's own `reason`
and stage timer fields directly from `DmError::Timeout`, never from
`last_durable_send`; `error` remains `timeout` and `detail` stays the existing
Display string.

Each `per_peer` entry also has `gossip_ack_ms_recent`, the total ACK wait (ms)
per send of the last 16 successful durable gossip-inbox sends to that peer
(oldest first), and `gossip_ack_ms_p95`, their nearest-rank 95th percentile
(#2378). Both are absent until the first such send. They are telemetry only: no
send timeout reads them.

`last_ack_publish_ms` is the receiver's last durable (v2) ACK publish
duration. Compare it with the sender's `ack_wait_ms` to see whether the ACK
publish itself or the reverse path held the waiter. The field is always
present (`null` until a v2 ACK has been published). `ack_publish_route_failed`
is the same counter as `stats.ack_publish_route_failed` and is also present
at the top level so a Tester can capture both keys on every durable 200/504.

`stats.ack_publish_route_failed` increments when the ACK never left this
recipient: both first-success hedge routes failed, or the bounded publisher
could not schedule the job (full queue / stopped worker). Read the pair as:

| `last_ack_publish_ms` | `ack_publish_route_failed` | Meaning |
|---|---|---|
| absent | unchanged | ACK was never scheduled (no durable v2 ACK publish on this daemon yet) |
| present | incremented | ACK publish was attempted and both routes failed |
| present | unchanged | ACK was handed to PlumTree; a sender 504 is a reverse-path / waiter miss |

These fields are measurement only. They are not a latency SLA. HTTP status
codes and sender 504 stage timer field names are unchanged.

## Inbound-by-topic counters (#674)

`GET /diagnostics/gossip` carries an `inbound_by_topic` object that attributes
inbound PubSub frames and bytes to a topic class, counted off the already-
decoded PlumTree header before any signature work — so refused and later-
discarded frames still count. Before this, inbound verify cost could only be
inferred from per-topic message-cache eviction rates.

```bash
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:12700/diagnostics/gossip
# "inbound_by_topic": {
#   "caps":          { "eager": { "frames": 4312, "bytes": 98211304 } },
#   "announce_blob": { "eager": { "frames": 2864, "bytes": 49132896 } }
# }
```

Shape: `{ class: { kind: { "frames": n, "bytes": n } } }`. Untouched
class/kind pairs are omitted, so a fresh daemon renders `{}`. The object is
[paged](api-reference.md#paging-of-get-diagnosticsgossip) by class. There are
five classes, so the default page holds all of them.

Stable class keys:

| Key | Topics |
|---|---|
| `announce_blob` | `x0x/announce/v3/blob` |
| `caps` | `x0x/caps/v1`, `x0x/caps/v1/request/targeted-v2`, `x0x/caps/v1/response/targeted-v2`, `x0x/caps/v2/digest` |
| `dm_bus` | `x0x/dm/v1/bus` |
| `presence` | `x0x.presence.global` |
| `other` | every other topic id |

Stable kind keys (matching the lowercase naming of `pubsub_stages`
`outbound_by_kind`): `eager`, `ihave`, `iwant`, `ping`, `ack`, `find`,
`presence`, `anti_entropy`, `shuffle`. Frames whose header does not decode
are unclassifiable and are not counted.

SG hop-local control frames (Wave 2 unsigned control batches, marker
`\xffSGCB\x01`, and key-cache control frames) carry no application topic and
are not in `inbound_by_topic`. They are counted in
`inbound_hop_local_control` (#2487):

```bash
# "inbound_hop_local_control": { "frames": 912, "bytes": 140321 }
```

`frames` and `bytes` count inbound hop-local control frames whose header
decoded. The count is taken before SG checks the session capability, so a
batch that SG later rejects still counts.

## Wave 2 counters (#2487)

`GET /diagnostics/gossip` carries a `wave2` object. It is saorsa-gossip's
`wave2_stats()` snapshot, unchanged. All fields are cumulative `u64`
counters since the daemon started:

| Field | Meaning |
|---|---|
| `unsigned_control_batches_sent` / `_received` | Unsigned 1-hop control batch frames sent, and received and accepted. |
| `unsigned_control_ops_sent` / `_received` | Control ops (IHAVE, PRUNE, GRAFT, IDONTWANT) inside those batches. |
| `unsigned_control_bytes_sent` / `_received` | Wire bytes of those batches. |
| `wire_prune_sent` / `_received`, `wire_graft_sent` / `_received` | Wire PRUNE and GRAFT ops. |
| `graft_timer_armed`, `graft_timer_cancelled_by_eager`, `graft_timer_primary_fired`, `graft_timer_fallback_fired` | GRAFT timers armed on Wave 2 IHAVE receipt, and their outcome. |
| `idontwant_sent` / `_received`, `idontwant_eager_suppressed` | IDONTWANT ops, and EAGER pushes skipped because of them. |
| `v3_content_bound_published`, `v3_content_bound_accepted`, `v3_content_bound_forged_rejected`, `v3_content_bound_stale_rejected`, `v3_policy_rejected` | MessageHeader v3 content-bound EAGER counters. |
| `v3_egress_skipped_legacy` | Outbound v3 EAGER sends skipped because the peer lacks `CAP_CONTENT_BOUND_MSG_ID`. |
| `duplicate_rate_limited` | Duplicate EAGER frames ignored by the per-sender duplicate limit. |

saorsa-gossip 0.7.10 did not expose how many peers negotiated
`CAP_UNSIGNED_CONTROL_V1`. #2468 adds a `wave2_negotiation` object beside
`wave2`:

| Field | Meaning |
|---|---|
| `confirmed_wave2_sessions` | saorsa-gossip `confirmed_wave2_session_count()`: active peer sessions whose two-phase Wave 2 (`Control::Capabilities`) negotiation is confirmed. `null` without a gossip runtime. |
| `connected_peers` | Transport connected-peer count. `null` when the peer list is unavailable (for example when the network is not initialised). |
| `confirmed_share` | `confirmed_wave2_sessions / connected_peers`, or `null` when there are no connected peers or either count is unavailable. The numerator counts gossip sessions and the denominator counts transport peers, so the two sets can differ and the share can exceed `1.0`. |
| `per_peer_available` | Always `false`: saorsa-gossip 0.7.12 exposes no per-peer negotiation outcome. |

The confirmed count covers sessions with any overlapping Wave 2 capability
(the local Wave 2 set includes `CAP_UNSIGNED_CONTROL_V1`), not
`CAP_UNSIGNED_CONTROL_V1` alone. A confirmed session is the best available
proxy for "peer can receive unsigned control batches".

#2468 also adds `caps_churn`, which gathers `x0x/caps/v1*` traffic:

- `caps_churn.inbound`: the `caps` class of `inbound_by_topic`, per kind,
  aggregated over all four caps topics (`{}` when that class has no entry).
- `caps_churn.outbound`: `outbound_by_topic_named` rows for `x0x/caps/v1`,
  `x0x/caps/v1/request/targeted-v2`, `x0x/caps/v1/response/targeted-v2` and
  `x0x/caps/v2/digest`, keyed by topic name. A caps topic appears once it
  has outbound traffic. Each row is listed once (under its first caps
  name), and a row with an empty `names` list is matched by its `name`.

IHAVE bytes per direction:

- Outbound: `pubsub_stages.outbound_by_kind.ihave` (`msgs`, `bytes`) counts
  signed IHAVE frames and IHAVE ops in unsigned batches. For a batch, SG
  divides the batch bytes between its ops by weight.
- Inbound, signed: `inbound_by_topic.<class>.ihave`.
- Inbound, in unsigned batches: there is no per-kind split. Use
  `wave2.unsigned_control_bytes_received` and `inbound_hop_local_control`.

The companion `/diagnostics/dm` counter `caps_advert_prefiltered_stale`
counts capability adverts and digest extensions that were dropped by the
freshness pre-check (#674) without an ML-DSA-65 verify because the store
already held state at least as new.

## Bandwidth counters

`GET /diagnostics/gossip` has a `bandwidth` object with the scheduled traffic
that this daemon starts itself. The counters are local, start at zero with the
daemon and are never sent to a peer.

| Field | Meaning |
|---|---|
| `outbound_bytes_by_class` | Sum of the `outbound_by_topic_named` rows for each class: `capabilities`, `identity`, `rendezvous`, `revocation`, `space_cards`, `direct_messages`, `key_move` and `other`. Presence beacons have no topic; `pubsub_stages.outbound_by_kind` counts them. |
| `revocation_publishes` | Times the revocation set was published, by trigger: `local`, `heartbeat_change`, `heartbeat_fallback` (2 h), `snapshot_new`, `snapshot_reconnect`, `snapshot_generation_bypass`. |
| `revocation_snapshots` | Results of the on-connect snapshots: `sent`, `not_sent`, `aborted`, `skipped_cooldown`, `bucket_empty`, `upload_fault`, `never_admitted`, `disconnected`. |
| `space_cards.published` | Public Space cards signed and published here as `owner` or `delegated_admin`. |
| `space_cards.withheld` | Cards not published because this agent is an `undelegated_admin`, `member` or `non_member`, or because the Space was deleted more than 48 h ago (`withdrawn_cutoff`). |
| `space_cards.refused_expired` | Received cards refused because they had expired. |
| `spaces` | Gauges: `withdrawn` Spaces held locally, `withdrawn_past_cutoff` that are no longer announced, `expired_cards_cached`. |
| `bootstrap_outbox` | `pending` obligations, `retries` sent, and `reconnect_retries` brought forward because the member returned. |
| `capability_digest_extension` | `sent`, and `delayed` by the limit of one request-triggered extension per 60 s. |
| `identity_publishes` | Individual identity-class topic publishes originated by this daemon (one announce can publish to multiple topics/versions), broken down by trigger: `periodic_heartbeat`, `on_connect`, `on_change`, `manual`, `other`, plus `total`, 60 s sliding-window `recent_per_minute`, and `avg_per_minute` since first counter use. |

## Per-kind efficiency counters (#1170 / Track E M1)

`GET /diagnostics/gossip` exposes `per_kind` for bus pressure, local delivery,
and outbound publish per PlumTree `MessageKind`. Per-kind verify CPU is not
in this slice. The pinned saorsa-gossip 0.5.97 crate has a per-kind verify
meter (`verify_by_kind_stats()`), but x0x does not read it yet (#1397) and
does not sample `stage_stats()` on the receive path.

`per_kind.current` is the open interval. `per_kind.last_completed` is the
previous finished interval, or `null` until the first rotation. A read does
not hide that finished interval. Every reader receives the same
`last_completed` until the next rotation replaces it. Use `last_completed`
for a stable rate. Use `current` for the interval that is still open.

Both intervals use this shape:

| Field | Meaning |
|---|---|
| `since_ts` | Unix milliseconds when the interval started. The clock starts when the meter is created, together with a zero baseline, so a delayed first read does not relabel older counts with the read time. |
| `window_secs` | Elapsed seconds of the interval, including a fraction of a second. The meter rotates after 60 seconds. A late read keeps the whole gap, which can be longer than 60. A non-empty interval is never `0`, so the rate Δcount / `window_secs` stays defined. An empty interval that has just opened may be `0`. |
| `kinds.<kind>.bus_dispatched` / `bus_dropped` | `bus_dispatched` counts frames whose header the pubsub worker already inspected for routing. `bus_dropped` counts recv-pump sheds (ADR 0013) and `try_send` full drops. The pump peeks a kind only after the shed threshold, or after `try_send` reports Full. A closed channel is not counted. A frame with no inspectable header is omitted from `bus_dispatched`. |
| `kinds.<kind>.delivered` | PlumTree deliveries to a local subscriber. **Eager-only.** Control kinds do not deliver payloads. Same-daemon `local:` hand-offs are not counted. |
| `kinds.<kind>.published` | Local mesh publishes. **Eager-only.** A local publish emits Eager wire frames. A `local:` publish does not. |
| `health.bus_pressure_kinds` | Kinds whose share of `bus_dispatched + bus_dropped` exceeds `bus_share_threshold` (default 0.40). |

Kind keys match `inbound_by_topic` / `outbound_by_kind`. Untouched kinds are
omitted. Rates use Δcount / `window_secs` inside one interval. Do not add
`current` to `last_completed`.

`health.bus_pressure_kinds` is a share of that interval. A kind that carries
most of the traffic, commonly `eager`, is listed when its share is above
0.40. That is the share signal. It is not, by itself, a fault.

The counters are process-wide. Every agent in the process adds to the same
bus, delivered, and published totals.

## Soak instrumentation (#288)

All fields below are on `GET /diagnostics/gossip`. Every counter is cumulative
and monotonic for the life of the process, so a rate needs two samples and the
clock: always record `uptime_secs` with a baseline, and discard a pair whose
`uptime_secs` went backwards (the daemon restarted, e.g. a self-update).
Use these rates, not host `%CPU`, for fleet acceptance — co-tenant `%CPU` is
invalid evidence (#656).

| JSON path | Meaning |
|---|---|
| `uptime_secs` | Seconds since this daemon started. |
| `inner_envelope_verify.count` | x0x inner-envelope (V2/V3 signed pub/sub message) ML-DSA-65 verifies executed, successful and failed. |
| `inner_envelope_verify.failed` | Subset of `count` whose signature did not verify. |
| `inner_envelope_verify.total_ns` | Cumulative wall-clock nanoseconds inside those verify calls. |
| `pubsub_stages.verify.count`, `.total_ns`, `.max_ns` | saorsa-gossip outer-frame verify stage (header ML-DSA-65 verify plus the ADR-012 payload-hash check), successful and failed. Duplicates dropped before verify are in `pubsub_stages.eager_duplicate_dropped_pre_verify`. |
| `dispatcher.<lane>.received`, `.completed`, `.timed_out` | Per-lane handler counts; `<lane>` is `pubsub`, `membership` or `bulk`. |
| `dispatcher.<lane>.total_elapsed_ns`, `.max_elapsed_ms` | Cumulative and worst handler wall-clock time. Mean = `total_elapsed_ns / (completed + timed_out)`. |
| `dispatcher.<lane>.over_100ms_count`, `.over_1s_count`, `.over_5s_count`, `.over_30s_count` | Cumulative (not disjoint) counts of handler invocations at or above each threshold. |
| `dispatcher.recv_depth.<lane>.latest`, `.max`, `.capacity` | Receive-queue depth sampled at dequeue. |

Combined observed-stage call rate =
Δ(`inner_envelope_verify.count` + `pubsub_stages.verify.count`) / Δ`uptime_secs`.

The `inner_envelope_verify` fields are independent lock-free counters, not an
atomic tuple snapshot. A verification in progress while the endpoint is read
can appear in `count` before its `failed` or `total_ns` update appears. Treat
failure ratios and mean verify time from small sample deltas as approximate;
use a sufficiently large window or combine adjacent windows. Do not require
the fields from one response, or one low-volume delta, to satisfy an exact
ratio invariant.

That combined rate is an **upper-bound proxy for cryptographic operations in
these two observed stages**, not an exact operation count and not a bound on
daemon-wide ML-DSA work. The two counters draw the line differently: the outer
`pubsub_stages.verify` stage times the whole saorsa-gossip verify call, so its
`count` INCLUDES frames whose public key or signature is malformed and fail
before any cryptography runs, whereas `inner_envelope_verify.count` excludes
those. Conversely, outer frames rejected on the header version / payload-hash
shape check return before the stage timer is recorded and are counted nowhere.

`inner_envelope_verify` counts one observation per call that reaches the
cryptographic verify. Envelopes rejected earlier (malformed key or signature,
agent-id/public-key mismatch) cost no ML-DSA work and are not counted. The
counters are process-wide, so they include every caller of the decode entry
points, not only gossip delivery.

The proxy can still be lower than total daemon verification work because it
does not include the paths below.

**Not covered by either verify counter:** presence-beacon verifies inside
`saorsa-gossip-presence` (Bulk lane); application-layer verifies that run after
delivery (e.g., not exhaustive: identity announcements, agent/group cards, DM
envelopes, revocations, KV and group state commits, CRDT provenance, forward
attestations, delegation and owner-mandate certificates); and QUIC handshake
verifies in `ant-quic`. Queue
*age* is not measured — only depth.

## API-unserved watchdog (#384)

The daemon arms a self-probe watchdog at startup: a dedicated OS thread
(outside the async runtime, so it survives a wedged runtime) issues a bare
`GET /health HTTP/1.0` over loopback every `probe_interval_secs` (default
10). If the probe is unserved — TCP accepted but HTTP never answered — for
`miss_threshold` consecutive probes (default 3) past `startup_grace_secs`
(default 90), the watchdog logs an `ERROR` with everything reachable without
tokio (PubSub dispatcher counters, the platform thread list, agent/machine
IDs) and then, when `abort_on_stall` resolves true, calls
`std::process::abort()` so a supervisor restarts the daemon and a core
dump/backtrace exists.

```toml
# x0xd.toml — all keys optional; section shows the defaults
[api_watchdog]
enabled = true            # master switch (default true)
probe_interval_secs = 10  # /health self-probe cadence
probe_timeout_secs = 3    # per-probe connect+read timeout
miss_threshold = 3        # consecutive misses (past grace) to trip
startup_grace_secs = 90   # failures before this never count
abort_on_stall = true     # default: auto — see below
```

`abort_on_stall` defaults to **auto**: resolved at arm time from the same
supervision detection the upgrade path uses — `true` when the daemon runs
under a supervisor (`INVOCATION_ID` set, parent process `systemd` outside a
provably non-service cgroup, or `X0X_SUPERVISED=1`), `false` for
terminal-launched daemons. A supervised
`Restart=always` unit therefore self-heals the #384 wedge shape (process
"active", `/health` accepts TCP and never answers, gossip producer 0/s);
an unsupervised daemon only logs. The watchdog disarms itself the moment
shutdown begins, and one probe success resets the miss count.

Every missed probe also emits a `WARN` (`x0x::api_watchdog` target) with the
miss count and probe outcome, so a developing wedge is visible in the
journal before the trip fires.

## Group delivery counters (#2872)

`GET /diagnostics/gossip` carries a `group_delivery` object. `mode` is the
`[gossip] group_delivery` value in force (`open`, `observe` or `roster`; see
[security.md](security.md#group-store-delivery)). Every other field is a `u64`.

| Field | Meaning |
|---|---|
| `restricted_topics` | Known store topics of non-public groups. A current count. |
| `pending_topics` | Known store topics whose group is not on the roster feed. A current count. |
| `refused_inbound` | Inbound frames and control operations refused from peers outside the roster. |
| `blocked_outbound` | Sends to peers outside the roster that were blocked, when planned or just before the transport. One frame can count more than once. |
| `prunes_sent` | PRUNEs sent to peers whose `EAGER` frame was refused. |
| `would_refuse_frames` | `observe` only: inbound frames that `roster` would refuse. SG hop-local control batches are not counted. |
| `leaf_ids_withheld` | Topic ids left out of the last Leaf Filter subscription plan. A current count. |
| `leaf_push_refused` | Leaf Filter pushes and `X0XV4E`/`X0XV4B` items refused, from non-members or on a topic that is `pending`. |
| `lightpush_refused` | LightPush requests refused from non-members. |
| `members_without_binding` | Distinct members of non-public groups with no verified machine. A current count. |

In `open` mode x0xd keeps no table, so these values stay 0. The `wave2`
object has the saorsa-gossip counters behind three of them
(`peer_filter_inbound_dropped`, `peer_filter_outbound_blocked` and
`peer_filter_prune_sent`) and `peer_filter_evicted`, the peers removed from a
topic after a policy change.

`GET /diagnostics/state-sync` gives each open store a `delivery` object:

| Field | Meaning |
|---|---|
| `state` | `open`, `restricted` (a non-public group) or `pending` (the group is not on the roster feed). |
| `path` | `direct`: a connected peer is an admitted member machine. `no_path`: there are other members and none is connected. `not_applicable`: every other case. |
| `roster_members` | Active members other than this agent. |
| `admitted_connected` | Connected peers that the roster admits. |
| `without_binding` | Members with no verified machine. |

`observe` fills in the same values and does not enforce them.

A member that runs v0.73.0 or earlier and has no direct connection to this node
shows as `no_path`. There is no separate value for it: these releases advertise
nothing that tells them apart from an unreachable member.

## Refused-topic counters (#2487)

`GET /diagnostics/gossip` carries a `refused_topic` object. It holds the
saorsa-gossip refused-topic counters (`saorsa-gossip-pubsub` 0.7.11). Both
fields are cumulative `u64` counts since startup.

```bash
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:12700/diagnostics/gossip
# "refused_topic": { "prune_sent": 3, "dropped": 41 }
```

| Field | Meaning |
|---|---|
| `prune_sent` | Wire PRUNEs sent to a peer that pushed `EAGER` for a refused topic. The rate limit is one per topic and peer per 10 s, and 16 per peer per 10 s. Only peers that negotiated `CAP_WIRE_PRUNE_GRAFT` get a PRUNE. |
| `dropped` | Inbound frames for a refused topic that saorsa-gossip dropped before signature verification (`EAGER`, `IHAVE`, `GRAFT`, `PRUNE`, `IDONTWANT`, anti-entropy, and `IWANT` with no local topic state). |

A node refuses these topics:

- `x0x/dm/v1/bus`, when `skip_legacy_dm_bus` is `true` (Full or Leaf).
- On a Leaf, every topic that the node does not subscribe to and did not
  publish to in the last 60 s. These frames also increment
  `participation.unsubscribed_refused_frames`.

A PRUNE moves the refusing node out of the sender's eager set for that topic.
The sender can still send lazy `IHAVE`, which the node drops and counts in
`dropped`. On a Full node with `skip_legacy_dm_bus = false`, both counters
stay `0`. No wire change: the PRUNE is the existing Wave 2 wire
PRUNE.

## Legacy DM bus delivery lanes (#2467)

`GET /diagnostics/dm` includes a top-level `legacy_bus_delivery` object
(measure only — from the 0.64 measurement plan). For each logical DM addressed to this node it records
whether a payload copy arrived on the per-recipient gossip inbox, on the
legacy bus `x0x/dm/v1/bus`, or both, and which lane carried the copy that
completed it.

```bash
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:12700/diagnostics/dm
# "legacy_bus_delivery": {
#   "settle_window_ms": 30000,
#   "completed_on_inbox": 120, "completed_on_bus": 4,
#   "bus_and_inbox": 3, "bus_only_settled": 1,
#   "bus_only_sender_inbox_observed": 0,
#   "bus_only_sender_no_inbox_observed": 1,
#   ...
# }
```

`bus_only_settled` counts DMs completed on the bus for which no inbox copy
was observed within 30 s of the bus completion. It is split into
`bus_only_sender_inbox_observed` and
`bus_only_sender_no_inbox_observed`; the latter is a proxy for a pre-inbox
or legacy sender, although a first-contact fallback rescue from an
inbox-capable sender also lands there. `per_peer` lists up to 256 senders
with their lane counts and `no_inbox_observed`. The sender-side fallback
publish counters `sender_fallback_publish_no_ack` and
`sender_fallback_publish_primary_failed` repeat the #1964 `stats` fields.
Tracking is bounded (10000 DMs, 4096 senders). Nothing here changes
delivery or `skip_legacy_dm_bus`. See
[`GET /diagnostics/dm`](api-reference.md#get-diagnosticsdm) for every field.
