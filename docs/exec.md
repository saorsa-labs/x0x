# x0x exec — constrained remote command execution

`x0x exec` is a Tier-1 operator/testing primitive for running a **non-interactive, strictly allowlisted** command on a remote `x0xd` over the existing x0x mesh.

It is intentionally not SSH:

- no PTY and no interactive shell;
- no `/bin/sh -c`, `bash -c`, globs, or regex allowlists;
- authorization is the signed x0x `(AgentId, MachineId)` pair plus the local contact/trust store;
- every command must match an ACL argv vector exactly, except for the built-in `<INT>` and `<URL_PATH>` templates.

## Transport and security model

Exec frames are carried inside the existing signed/encrypted gossip-DM envelope. The client forces the gossip-DM path (`require_gossip = true`) and does not use the legacy raw-QUIC direct-message fallback.

The daemon routes payloads with the stable `x0x-exec-v1\0` prefix to the exec service before generic `/direct/events` fan-out, so exec frames do not appear as normal direct messages.

Remote execution is processed only when all of the following are true:

1. the DM envelope signature verifies the requester `AgentId`;
2. the sender's `AgentId → MachineId` binding is verified;
3. the local trust evaluator returns `Accept` (an owner-trusted pair, ADR-0070 §1, or a holder of a current `Exec` share grant, ADR-0070 §2, counts as `Accept` unless it is `Blocked`);
4. the ACL contains the exact `(agent_id, machine_id)` pair, or the pair is owner-trusted and the ACL has a `principal = "owner"` entry, or the requester holds a current `Exec` share grant and the ACL has a `principal = "grant"` entry;
5. the argv vector matches an allowed command;
6. stdin, timeout, concurrency, and output caps pass.

**Caller-authentication trust anchor.** Exec authorization rests on the `(agent_id, machine_id)` pair being *cryptographically* authenticated, not merely claimed: both fields are mandatory in every ACL entry, and the `machine_id` is the QUIC peer identity established by the post-quantum (ML-DSA-65) transport handshake — an attacker cannot present a forged `machine_id` without the peer's machine keypair. So an exec request is honored only from hardware the operator explicitly pinned in the ACL. This invariant must survive refactors (issue #195). A `principal = "owner"` entry (below) replaces the explicit pin with an equally cryptographic one: the same transport-authenticated `machine_id` must hold a current enrollment signed by this install's owner key, and the agent must hold a certificate signed by that same key.

## ACL location

Default path:

- Linux: `/etc/x0x/exec-acl.toml`
- macOS: `/usr/local/etc/x0x/exec-acl.toml`

Override for tests:

```bash
x0xd --exec-acl ./exec-acl.toml
```

Missing default ACL means exec is disabled and the daemon still starts. A missing path supplied with `--exec-acl` is an error. A malformed ACL always fails closed and prevents daemon startup or `x0xd --check` success.

## Minimal ACL

```toml
[exec]
enabled = true
max_stdout_bytes = 16777216
max_stderr_bytes = 16777216
max_stdin_bytes = 1048576
max_duration_secs = 300
max_concurrent_per_agent = 4
max_concurrent_total = 32
warn_stdout_bytes = 8388608
warn_stderr_bytes = 8388608
warn_duration_secs = 60
audit_log_path = "/var/log/x0x/exec.log"

[[exec.allow]]
description = "ops-laptop"
agent_id = "<64-hex-agent-id>"
machine_id = "<64-hex-machine-id>"

[[exec.allow.commands]]
argv = ["systemctl", "status", "x0xd"]

[[exec.allow.commands]]
argv = ["journalctl", "-u", "x0xd", "-n", "<INT>"]

[[exec.allow.commands]]
argv = ["curl", "-s", "http://127.0.0.1:12600<URL_PATH>"]
```

Supported templates:

- `<INT>`: positive integer `1..999999`;
- `<URL_PATH>`: absolute path using only `A-Za-z0-9/_.-`, no `..`, max 257 chars including leading `/`;
- a literal prefix ending in `<URL_PATH>`, e.g. `http://127.0.0.1:12600<URL_PATH>`.

Any other `<...>` token is a parse error.

Prefer a literal absolute path for `argv[0]` (`/usr/bin/systemctl`, not `systemctl`). A relative name is looked up in the daemon's fixed `PATH`, which starts with `/usr/local/sbin` and `/usr/local/bin`, so anyone who can write there can replace the command. A template as `argv[0]` lets the remote requester choose the program. Both still load, but `x0xd` logs a warning each time it loads the entry (including under `--check`). The request must send the same `argv[0]` as the ACL.

### `principal = "owner"` (ADR-0070 §1)

An entry may name the owner principal instead of an exact pair:

```toml
[[exec.allow]]
description = "any of my own machines"
principal = "owner"

[[exec.allow.commands]]
argv = ["systemctl", "status", "x0xd"]
```

It matches any **owner-trusted** requester: the agent presents a valid, unexpired `AgentCertificate` signed by this install's owner (`user.key`), its machine holds a current owner enrollment (`/sync/devices`, ADR-0041; an enrollment made on another owner device counts once it has synced, #1107), and neither the agent, the machine nor their binding is revoked. A `Blocked` contact is never owner-trusted, and an install with no owner key never matches an owner entry.

- Owner trust **does not open exec by itself.** With no `principal = "owner"` entry an owner-trusted requester is denied (`agent_machine_not_in_acl`). The shipped defaults contain no owner entry.
- **Same-owner exec is opt-in (#2476).** Owner setup never writes a `principal = "owner"` entry. To let your own machines run allowlisted commands, enable an exec ACL floor and add the owner entry, for example `x0x acl exec add '{"principal":"owner","commands":[{"argv":["uptime"]}]}'`.
- Argv stays an exact allowlist; caps and `max_duration_secs` apply as for pair entries.
- An owner entry must not also set `agent_id` or `machine_id`; an entry with neither a principal nor both ids, or with any other principal value, is a load-time error.
- Owner entries can be added at runtime; see below.

### `principal = "grant"` (ADR-0070 §2)

```toml
[[exec.allow]]
description = "people I have shared this agent with"
principal = "grant"

[[exec.allow.commands]]
argv = ["uptime"]
```

It matches a requester that holds a **current ShareGrant with the `Exec` capability** for this daemon's agent (`x0x grant issue`). Argv stays an exact allowlist; caps and `max_duration_secs` apply as for other entries.

- A grant never opens exec by itself: with no `principal = "grant"` entry the grantee is denied (`agent_machine_not_in_acl`), and a grant without `Exec` never matches a grant entry.
- A grant counts only when it is signed by this install's owner, lists this daemon's agent, and is inside its `[not_before, expiry)` window. The requester's `machine_id` must equal the agent's **authenticated** binding (an attested DM origin, or a verified identity announcement); a sender-claimed machine with no binding gets nothing. Revoked grants, revoked agents/machines/bindings, and `Blocked` contacts get nothing. `x0x grant revoke` takes effect at the next request, without a restart.
- A grant entry must not set `agent_id` or `machine_id`. The API refuses it with `409` on an install with no owner key.

### Managing the ACL at runtime (ADR-0070 §3)

The TOML file is the **floor**. The daemon never rewrites it, and its entries cannot be removed through the API (`409`). The owner can add entries through REST/CLI (durable API token only; session and rider tokens get `403`). They persist in `<data_dir>/acl/exec-overlay.json`. The effective ACL is the floor plus the overlay.

```bash
x0x acl exec list
x0x acl exec add '{"principal":"owner","commands":[{"argv":["uptime"]}]}'
x0x acl exec rm api-0123456789abcdef
x0x acl reload                  # also SIGHUP
```

- The JSON body is the `[[exec.allow]]` entry schema. It is validated by the same parser as the file. Caps, audit settings and `enabled` come only from the floor.
- API entries are refused with `409` while the floor disables exec. `principal = "owner"` and `principal = "grant"` entries are refused with `409` on an install with no owner key.
- A reload is rejected, and the last good ACL kept, when the file or overlay is malformed or invalid, when it would switch exec on or off, or when it would change `audit_log_path`/`audit_tasklist_id` (the audit sink is bound at start). The reason and counters appear under `acl_reload` in `GET /diagnostics/exec`. Caps and allow entries do hot-reload.
- Requests already admitted keep the policy they were checked against.
- As for connect, the overlay only adds access. A malformed `exec-overlay.json` leaves the daemon running on the floor alone, is reported under `acl_reload.overlay_error` in `/diagnostics/exec`, and blocks API writes (`409`) until a reload succeeds. Overlay writes are atomic and `0600`.

Every request argv token is also checked for shell metacharacters (`;`, `|`, `&`, `>`, `<`, backtick, `$`, newline, and NUL). This is defence in depth; commands are still spawned without a shell. The list is advisory and incomplete by design: `*`, `?`, `~`, quotes, parentheses, backslash and carriage return are allowed, because an ACL literal may contain them. The exact argv match is the real control.

## CLI

```bash
# Run an allowlisted command.
x0x exec <agent_id> -- systemctl status x0xd

# Timeout in seconds; remote ACL caps still apply.
x0x exec <agent_id> --timeout 30 -- journalctl -u x0xd -n 100

# Send stdin from a local file.
x0x exec <agent_id> --stdin-file payload.bin -- some-tool --consume-stdin

# Start a run and return its request_id at once; read the result later.
x0x exec <agent_id> --async -- journalctl -u x0xd -n 100
x0x exec result <request_id>

# Cancel a local in-flight request (flag form, or the `cancel` subcommand).
x0x exec <agent_id> --cancel <request_id>
x0x exec cancel <request_id>

# List local pending and remote active sessions.
x0x exec sessions

# Local exec diagnostics.
x0x diagnostics exec
```

`sessions`, `cancel` and `result` are real `exec` subcommands (see `x0x exec --help`),
not positional sentinels. They never shadow a real target: agent IDs are
64-char hex strings, so the bare words `sessions`/`cancel`/`result` can never be a valid
`<agent_id>`.

For binary output, use `--json` and decode `stdout_b64` / `stderr_b64`.

## REST API

All endpoints require the normal local daemon bearer token.

### `POST /exec/run`

Request:

```json
{
  "agent_id": "<64-hex-agent-id>",
  "argv": ["journalctl", "-u", "x0xd", "-n", "100"],
  "timeout_ms": 30000,
  "stdin_b64": null
}
```

Response:

```json
{
  "ok": true,
  "request_id": "<32-hex-request-id>",
  "code": 0,
  "signal": null,
  "duration_ms": 421,
  "stdout_b64": "...",
  "stderr_b64": "",
  "stdout_bytes_total": 1024,
  "stderr_bytes_total": 0,
  "truncated": false,
  "denial_reason": null,
  "warnings": []
}
```

Denials are returned as a normal terminal result with `denial_reason` set, for example `"argv_not_allowed"`. The exception is `unverified_sender`: the target drops the request without a reply, because the sender is only claimed, so the caller times out. The target counts it in `denial_breakdown`.

Set `"async": true` to get `202` with a `request_id` at once. The run continues when the client disconnects, and the daemon pushes `exec.completed` when it ends. Limits and event fields: [Async runs](api-reference.md#async-runs).

### `GET /exec/run/:request_id`

Reads the state or result of an async run. Needs the durable API token.

### `POST /exec/cancel`

```json
{ "request_id": "<32-hex-request-id>", "agent_id": "<optional-target-agent-id>" }
```

### `GET /exec/sessions`

Lists local pending client requests and remote child sessions.

### `GET /diagnostics/exec`

Reports whether exec is enabled, active session counts, denial/cap counters, recent warnings, and a safe ACL summary. Full ACL contents are deliberately not exposed.

## Runtime behaviour

- Environment is scrubbed to `PATH`, `HOME`, `LANG=C.UTF-8`, and `LC_ALL=C.UTF-8`.
- Requester-controlled `cwd` is rejected in v1; use `default_cwd` in the ACL if needed.
- Output caps stop forwarding but continue draining and counting child pipes, preventing child deadlock.
- The client renews an exec lease every 15 s while waiting. If renewals stop for 30 s, the remote child is terminated; a closed connection ends it at once. A server that does not advertise `exec_long_lease_v1` holds the lease for 4 s, so the client renews every 2 s for it.
- Cancellation and lease expiry send SIGTERM first, then SIGKILL after the grace window.
- Audit events are appended to `audit_log_path` as JSONL and fsynced per entry.

## Audit log limits

- **Size:** the daemon rotates the log before it would pass 16 MiB and keeps four older files, `<audit_log_path>.1` (newest) to `.4`. Export the log if you need longer retention. External rotation such as `logrotate` still works, because the log is reopened for each entry.
- **Permissions (Unix):** the log is created `0600`, and any directory the daemon creates for it is `0700`. An existing looser log is changed to `0600` at the next entry, so a log shipper that reads it as another user needs its own access. An existing directory is not changed.
- **Denied requests:** the recorded `argv` is cut to 256 bytes and 32 tokens, with `"argv_truncated": true` when something was cut. At most 5 denials a minute are written for each verified, trusted sender. All `unverified_sender` denials share one such budget, and so do all `trust_rejected` denials. `spawn_failed` is always written.
- **Suppressed denials:** denials over the budget are totalled in a `denials_suppressed` event (`count`, with `agent_id` or `reason`), written about every 30 seconds and at shutdown. `/diagnostics/exec` counts them in `totals.audit_denials_suppressed`; `requests_denied` and `denial_breakdown` still count every denial.

## Audit mirror v1.1 waiver

Tier 1 treats the local JSONL file as the authoritative audit record. The ACL field `audit_tasklist_id` is parsed and preserved for forward compatibility, but CRDT TaskList mirroring is explicitly deferred to v1.1. Operators should not rely on TaskList audit replication until that follow-up lands; use `audit_log_path` plus `/diagnostics/exec` for v1 acceptance and incident review.

## Pre-flight validation

```bash
x0xd --check --exec-acl ./exec-acl.toml
```

This validates TOML syntax, required fields, ID hex lengths, caps, and allowed templates without starting the daemon.
