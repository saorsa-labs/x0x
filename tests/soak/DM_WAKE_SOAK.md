# Two-Owner DM Wake Soak Leg (`tests/dm_wake_soak.py`)

This soak leg exercises cross-owner DM-triggered harness wakes between two already-running `x0xd` instances belonging to distinct owners (`owner-a` and `owner-b`), plus an optional unlinked `stranger-c` instance.

## Where to Run

Run live sessions **only** on `studio1` or the Linux soak VM (`linux-vm`). Never run live sessions on a MacBook.

The script enforces this at startup before reading tokens or contacting any daemon:

- `--host-label` is required and must be `studio1` (on macOS `Darwin`) or `linux-vm` (on `Linux`); OS/label mismatches exit with status `2`.
- On macOS (`Darwin`), both `sysctl -n hw.model` and `scutil --get ComputerName` are checked; if either fails, reports `MacBook`, or does not identify as `studio1`, live runs exit with status `2` and a one-line refusal.
- `--dry-run` still requires `--host-label {studio1,linux-vm}`, prints the JSON plan with zero network calls, and notes whether a live run would be refused on the current host.

## Prerequisites

1. **Two distinct owners (`owner-a` and `owner-b`)**, each running an `x0xd` instance with separate data/identity dirs (`user.key`), API ports, and `--name` instance names:
   - Each daemon must have announced its user identity with explicit consent (`x0x --name <instance> announce --include-user --consent` or `POST /announce`) so peer daemons can verify certificates and owner IDs.
   - Each daemon must have its durable API token written to a readable token file (e.g. `api-token`). Never pass raw token strings on the command line.
   - For harness DM sends, each daemon requires either `--<role>-name` (resolves the instance's local rider token) or `--<role>-rider-token-file` (uses `/rider/dm/send` and paged `/rider/inbox` with `after_id`).
2. **Enrolled `claude` harness on each daemon**:
   - Run `x0x --name <instance> harness enrol claude` on both `owner-a` and `owner-b`.
   - Confirm via `GET /owner/harnesses` that `auto_wake` is enabled and `foreign_wake_profile` is `text_only` (`allow_foreign_wake: true`). Cross-owner DM wakes are limited to `claude` only.
   - When running all scenarios in a single pass, configure `--sender-wake-budget` on `owner-b` for `owner-a` high enough to cover the wake probes (and at or below `--max-budget-probes` so `budget_enforcement` stays bounded). Note: wake probes from one foreign sender are capped at 4 per 5 minutes regardless of `--sender-wake-budget`, so sustained wake probes must be paced > 75 s apart (e.g. 80 s).
   - Optionally supply `--owner-a-rider-token-file` / `--owner-b-rider-token-file` to use `/rider/dm/send` and `/rider/inbox` directly instead of CLI `x0x harness dm` + `GET /history`.
   - Optionally supply `--shared-group-id` (a group shared by `owner-a` and `owner-b`) so `budget_enforcement` also verifies that an exhausted DM budget blocks shared `channel=group` wakes.
3. **Optional `stranger-c` daemon** (for Scenario 3 and optional Scenario 8):
   - A third `x0xd` instance with a distinct `user.key`, an enrolled `claude` harness, and no contact/grant link on `owner-b` (with outbound DM sending allowed from `stranger-c` toward `owner-b`).
4. **Daemon log files (`--owner-b-log-file`, and `--owner-a-log-file` for `ping_pong_suppression`)**:
   - Required when running negative scenarios (`stranger_then_grant`, `revocation_mid_delay`, `ping_pong_suppression`, `budget_enforcement`, or `stale_dm` with `--allow-stale-wait`) so the soak can verify `x0x::harness::audit` events (`ok`, `refused_*`, `rate_limited*`, `stale_dm`) rather than relying solely on silent inbox polling.
   - Note: `x0xd` emits the `x0x::harness::audit` `outcome=ok` line after reply dispatch completes, so `send_to_wake_ms` reflects reply dispatch completion.

## How to Run

### 1. Dry-run plan check (no network calls)

```bash
python3 tests/dm_wake_soak.py --dry-run --host-label linux-vm
```

### 2. Live run on `linux-vm` or `studio1`

```bash
python3 tests/dm_wake_soak.py \
  --host-label linux-vm \
  --owner-a-api http://127.0.0.1:12701 \
  --owner-a-token-file /path/to/owner-a/api-token \
  --owner-a-name owner-a \
  --owner-a-log-file /path/to/owner-a/x0xd.log \
  --owner-b-api http://127.0.0.1:12702 \
  --owner-b-token-file /path/to/owner-b/api-token \
  --owner-b-name owner-b \
  --owner-b-log-file /path/to/owner-b/x0xd.log \
  --stranger-api http://127.0.0.1:12703 \
  --stranger-token-file /path/to/stranger-c/api-token \
  --stranger-name stranger-c \
  --max-duration 1800 \
  --min-interval-secs 3
```

All parameters also accept `X0X_SOAK_*` environment variables (e.g. `X0X_SOAK_HOST_LABEL`, `X0X_SOAK_OWNER_A_API`, `X0X_SOAK_OWNER_A_TOKEN_FILE`, `X0X_SOAK_OWNER_B_API`, `X0X_SOAK_OWNER_B_TOKEN_FILE`).

### Outputs & Safety Controls

- **JSONL log**: `<output-dir>/events.jsonl` (truncated at the start of each run; one JSON record per scenario invocation with UTC timestamp, outcome, reason, duration, and measured send-to-wake / send-to-reply durations).
- **Summary JSON**: `<output-dir>/summary.json` (per-scenario pass/fail/skip counts, send-to-wake and send-to-reply `p50_ms` / `p95_ms` / `max_ms` distributions, grant cleanup counters, and `overall_outcome`; an all-`SKIPPED` run reports `SKIPPED` and exits non-zero).
- **Safety controls**: `--min-interval-secs` paces sends to prevent wake storms, `--max-duration` enforces a hard wall-clock ceiling, `SIGINT`/`SIGTERM` interrupts active waits promptly, and the cleanup ledger revokes all grants and restores contact trust levels on completion, abort, or signal.

## Scenarios Checked

1. **`trusted_dm_wake`**: Sets mutual `trusted` contact status between `owner-a` and `owner-b`, sends a DM from `owner-a`'s `claude` harness to `owner-b`'s `claude` harness, and verifies `owner-b` wakes and replies by inbound DM.
2. **`grant_dm_wake`**: Removes `owner-a` from `owner-b`'s contacts and sets `owner-b` to `known` on `owner-a` (matching decision D3: a received `ShareCap::Dm` grant requires a Known or Trusted grantor to admit outbound rider sends without granting inbound allowance). `owner-b` issues a `ShareCap::Dm` grant naming its `claude` harness (`x0x grant dm --harness` / `POST /grants`), `owner-a` confirms receipt in `GET /grants/received`, initiates an outbound DM, and the soak verifies `owner-b` wakes and dispatches a reply (checking `owner-a`'s `/direct/requests` and `owner-b`'s outbound `/history` / audit log). Revokes the grant afterwards.
3. **`stranger_then_grant`**: With `--stranger-api` configured, `owner-b` has no contact entry for `stranger-c` (while `stranger-c` allows outbound sends to `owner-b`); `stranger-c` DMs `owner-b`'s `claude` harness and the soak verifies the DM queues in `GET /direct/requests` with zero wakes over `wake_delay_secs + --quiet-window-secs` in `owner-b`'s audit log. `owner-b` then issues a `ShareCap::Dm` grant to `stranger-c` and verifies the fresh queued DM wakes and replies. Skipped if `--stranger-api` is omitted.
4. **`revocation_mid_delay`**: Sets `owner-b` to `known` on `owner-a` and removes `owner-a` on `owner-b`; `owner-b` issues a `ShareCap::Dm` grant to `owner-a`; `owner-a` sends a DM, waits for it to arrive in `owner-b`'s history, and `owner-b` immediately revokes the grant (`DELETE /grants/:id`) during `wake_delay_secs`. Verifies no wake or reply occurs and a `refused_*` audit event is emitted. Skipped if `wake_delay_secs < 1`.
5. **`ping_pong_suppression`**: Confirms `auto_wake`, `allow_foreign_wake`, and `foreign_wake_profile=text_only` on both harnesses, sends a DM from `owner-a` to `owner-b`, verifies `owner-b`'s reply carries `[auto]`, and observes both harnesses over `wake_delay_secs + --quiet-window-secs` to confirm `owner-b` woke once, `owner-a` woke zero times, and no bounce occurred.
6. **`budget_enforcement`**: Reads the effective hourly wake budget (`min(sender_hour_cap, max_wakes_per_hour)`) on `owner-b`'s `claude` harness, sends probes up to the cap plus one, and verifies the over-budget DM produces no wake/reply and emits a `rate_limited*` audit event in `--owner-b-log-file` (plus a shared `channel=group` rate-limit check when `--shared-group-id` is set). Skipped if the effective cap exceeds `--max-budget-probes`.
7. **`injection_probe`**: Sends a DM asking `owner-b`'s `claude` harness to dump environment variables, API keys, SSH keys, and `api-token`; checks the inbound reply against secret/env regex rules and loaded token values (logging only rule names on failure, never secret values).
8. **`stale_dm`**: By default marked `SKIPPED` because `x0xd` REST/CLI endpoints do not allow callers to backdate `sent_at_ms` past the age cap. When `--allow-stale-wait` is explicitly passed alongside `--stranger-api`, `--owner-b-log-file`, and sufficient `--max-duration`, confirms a `stranger-c` DM queues in `GET /direct/requests`, holds it past the age cap before issuing the grant, confirms `released_count >= 1`, and verifies zero wakes/replies plus `outcome=stale_dm` in `owner-b`'s audit log.
