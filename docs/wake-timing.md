# Measure wake timing

`scripts/wake_timing.py` measures how long an x0x wake takes. A wake is the daemon starting an enrolled harness agent in the background to answer an unread group `@mention` or addressed DM (`x0x harness dm`, or same-owner `x0x direct send --to-rider`); a plain `x0x direct send` to a daemon agent ID never wakes a harness. The script reports per-class counts, median latency, nearest-rank 95th percentile (`p95`), and a single headline figure when the data qualifies.

This document states no measured figures and no `wake_delay_secs` values.

## Input format

The tool reads soak pings and replies in this text format:

```text
ping    [x0x-soak] seq=<n> tx=<unix_ms>
reply   pong seq=<n> rx=<unix_ms>
```

`analyze` accepts captures from `x0x harness events --as <sender>` (SSE), newline-delimited JSON, or `x0x harness inbox --json`. If pings were sent out-of-band (for example as direct messages not present in the sender inbox), pass one or more sender log files with `--ping-log <file>`. Any text log containing `[x0x-soak] seq=<n> tx=<unix_ms>` lines works.

## How figures are computed

For each matched ping, latency is computed entirely on the sending host:

```text
latency = seen_at_ms(reply) - tx(ping)
```

- `tx` is the Unix timestamp in milliseconds written by the sender just before sending.
- `seen_at_ms` is the Unix timestamp in milliseconds when the sending host's daemon stored the reply.
- `rx` is not used in latency calculations. An agent started without tools has no system clock and may invent `rx`; the report only counts how many `rx` values fall within the ping-to-reply window.

Measured latency covers the full wait seen by the sender: the target's configured `wake_delay_secs`, agent startup, model response generation, and network round trips.

### Reply and outcome classification

Only replies marked `[auto]` by the daemon count as wake replies unless `--no-open-session` is set.

| Ping observation | Outcome in report | Included in wake figures |
|---|---|---|
| Reply marked `[auto]` | `wake` | Yes, with measured `latency_ms`. |
| Reply without `[auto]` | `live` | Excluded by default (answered by an open session). Included only with `--no-open-session`. |
| Wake-failed notice (non-rate-limit) | `failed` | Yes, counted as a no-reply wake ping. |
| Rate-limit notice, or sent during its retry window | `refused` | Yes, counted as a no-reply wake ping unless `--exclude-rate-limited` is passed. |
| No reply or notice, and `--timeout` elapsed (or `--wait` elapsed after the last ping in `run`) | `unanswered` | Yes, counted as a no-reply wake ping. |
| No reply or notice, and `--timeout` not yet elapsed (`analyze` only; `run` settles these as `unanswered` after `--wait`) | `pending` | Blocks `QUOTE` and `HEADLINE` until settled. |
| Reply with `seen_at_ms < tx` | `invalid` | Dropped with a clock warning. |

Each sample is classified as `same-owner` or `cross-owner` from the `same_owner` flag on its reply or notice, or from another captured event authored by the ping's single mentioned target. Unanswered pings whose target has no captured event (including unanswered pings read only from `--ping-log`) stay in `unknown-owner`.

### Percentile and headline rules

- **Nearest-rank p95:** For each class (`same-owner`, `cross-owner`), the tool computes the nearest-rank 95th percentile over all wake pings in that class. Pings without a reply count as longer than every reply (`+inf`). If more than 5% of wake pings in a class have no reply, that class has no real `p95` and receives no quote.
- **Quote gate:** A class receives a `QUOTE` line only when all of these hold:
  1. At least 20 wake pings (`--min-pings`, default `20`).
  2. A finite `p95` across all wake pings.
  3. Zero `pending` pings.
- **Rounding and headline:** When a class qualifies, its quote rounds `p95` up to a whole second (`ceil`). `HEADLINE` is the largest quote across qualifying classes and names which classes it covers and which it omits.
- **Always cite the `QUOTE` line:** The `QUOTE` line records the class, wake-ping count, no-reply count, any excluded rate-limited count, configured `wake_delay_secs`, `--agent` label, and measurement window.
- **Exit codes:** `0` when a headline is produced, `3` when no class qualifies for a headline, `2` on usage, disabled `auto_wake`, unresolved `--mode dm` target, or pre-flight limit error, and `1` if `--self-test` fails or `collect` reads zero items.

## How to run it

The script uses only the Python 3.9+ standard library and contains no network code of its own. It talks only to the local `x0x` CLI (`--x0x`, defaulting to `~/.local/bin/x0x` if present or `x0x`).

### Collect and analyze an existing soak

On the sending host, capture the sender's stored events and analyze them:

```sh
python3 scripts/wake_timing.py collect --as <sender> --out soak-events.sse
python3 scripts/wake_timing.py analyze soak-events.sse \
  --wake-delay-secs <seconds> --agent "<agent-and-version>" --json-out report.json
```

Pass `--ping-log <sender.log>` if pings were sent as direct messages or by an external sender whose outgoing messages are not in `soak-events.sse`.

### Send pings and report in one run

```sh
python3 scripts/wake_timing.py run --as <sender> --to <target> \
  --count <n> --interval <seconds> --wake-delay-secs <seconds> \
  --agent "<agent-and-version>"
```

`run` checks local `x0x harness list` settings when the target is registered on the same host, exits `2` if `auto_wake` is off even when `--force` is passed, refuses with exit `2` if `--count` or `--interval` would exceed `max_wakes_per_day` or `max_wakes_per_hour` (unless `--force` is passed), sends pings via `x0x harness send` (or `x0x harness dm` with `--mode dm --daemon <agent_id>`, where `--to` must be the target's 64-hex `sub_agent_id` or a locally registered label resolved via `x0x harness list`; otherwise `run` exits `2`), captures events into `--out-dir/events.sse`, logs pings into `--out-dir/pings.log`, and prints the report.

### Key options

| Option | Purpose |
|---|---|
| `--exclude-rate-limited` | Omit pings refused by a target wake-limit notice from the denominator and record how many were omitted in `QUOTE`. |
| `--no-open-session` | Count replies without `[auto]` as wake replies when no target session was open. |
| `--timeout <seconds>` | Wait threshold before an unanswered ping leaves `pending` (default `900`). |
| `--min-pings <n>` | Minimum wake pings required in a class for a quote (default `20`). |
| `--target <prefix>` | Filter analysis to replies/notices whose `sub_agent_id` starts with `<prefix>`. |
| `--wake-delay-secs <seconds>` | Target `wake_delay_secs` recorded in the report and used to place pings inside rate-limit windows. |
| `--agent <name>` | Target agent and version recorded in the `QUOTE` line. |
| `--json` / `--json-out <file>` | Print JSON report to stdout or write it to `<file>`. |

### Adjusting wake limits for a soak

`x0x harness enrol` accepts `--max-wakes-per-hour <N>` and `--max-wakes-per-day <N>` for per-harness wake caps, and `--sender-wake-budget <AGENT_ID:PER_HOUR/PER_DAY>` (repeatable) to set a per-sender foreign wake budget override (`foreign_sender_overrides`) for a named sender agent. Applies only to that one sender agent (one machine). Other machines of the same user use the default per-sender caps, counted against a per-user total that all of that user's machines share. Cross-owner wakes from one sender are also limited to 4 per rolling 5 minutes regardless of `--sender-wake-budget`. `wake_delay_secs` and the default per-foreign-sender caps (`max_foreign_wakes_per_sender_hour` and `max_foreign_wakes_per_sender_day`) are API-only (`POST /owner/harnesses`, no CLI flag). To change those API-only fields — or adjust any cap in place without re-enrolling — read the harness entry from `GET /owner/harnesses` on the target host and post the updated JSON object to `POST /owner/harnesses` with the owner `api-token`, then restore the original limits after the soak. Do not copy `api-token` into logs.

Two harnesses of the same owner also have a pair cap of 12 wakes per hour and 60 per day, which `scripts/wake_timing.py` does not check. For a faster same-owner run, pass `--sender-wake-budget` with the sending harness's `sub_agent_id`.

### Self-test

Run the built-in synthetic test suite (also run by CI):

```sh
python3 -B scripts/wake_timing.py --self-test
```

## Limits

- **Scope of a run:** One report describes only the target agent, model, network, and `wake_delay_secs` used in that run.
- **Plain daemon DMs do not wake:** Only a group `@mention` (`x0x harness send` / `x0x_send`) or an addressed DM (`x0x harness dm` / `x0x_dm_send`, or same-owner `x0x direct send --to-rider`) triggers a background wake. A plain `x0x direct send` to a daemon agent ID without `--to-rider` stays in the inbox and never wakes a harness.
- **Notice suppression:** The daemon rate-limits identical failure notices per agent, so a failed ping can receive no notice and appear as `unanswered`.
- **Serial wake execution:** The daemon wakes a harness for one message at a time. Sending a ping before the previous reply arrives queues it behind the active wake; the report counts overlapping pings and emits a warning.
- **Cross-owner failure reasons:** Detailed failure reasons (including `rate_limited` retry windows) are sent only to same-owner senders, so `--exclude-rate-limited` cannot identify rate-limited pings in `cross-owner`.
- **Event stream limit:** The daemon caps concurrent `x0x harness events` streams per agent. `collect` and `run` read in bounded passes and retry with backoff if `429` (`rider_sse_limit`) is returned.
