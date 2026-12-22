# x0xd service contract

The `x0x` CLI does not link the daemon lifecycle code. It runs the sibling
`x0xd` with argv and reads stdout, stderr and the exit code. This document
states that contract. Decision: D3 of the crate-split plan (9 Dec 2026).

## Who runs what

| CLI command | `x0xd` argv |
|---|---|
| `x0x [--name N] start [--config P] [--foreground]` | `x0xd service start [--name=N] [--config=P] [--foreground]` |
| `x0x [--name N] [--json] stop [--for-good]` | `x0xd service stop [--name=N] [--for-good] [--json]` |
| `x0x [--name N] restart` | `x0xd service restart [--name=N]` |
| `x0x [--name N] autostart [--launcher]` | `x0xd service autostart [--name=N] [--launcher] [--cli=X]` |
| `x0x autostart --repair [--launcher] [--dry-run]` | `x0xd service autostart-repair [--launcher] [--dry-run] [--cli=X]` |
| `x0x autostart --remove` | `x0xd service autostart-remove` |
| `x0x instances` | `x0xd service instances` |
| `x0x [--name N] [--api A] [--json] doctor [--bundle [P]]` | `x0xd service doctor [--name=N] [--api=A] [--json] [--dump-request] [--bundle \| --bundle=P]` |
| `x0x [--name N] identity rebuild-revocation-store --carrier C [--from P] [--empty] [--confirm-empty]` | `x0xd admin identity install-revocation-store [--name=N] --carrier=C [--from=P] [--empty] [--confirm-empty]` |

- The CLI writes every flag value as `--flag=value`, so a value that starts
  with `-` stays a value.
- `--cli=X` is the path of the running `x0x` (`current_exe`). `x0xd` records
  it as the CLI in the macOS plan anchor when no `x0x` is next to `x0xd`.
  The CLI omits `--cli` only when it cannot find its own path; `x0xd` then
  fails if it needs one.
- `--json` is sent when the CLI got `--json` or `--format json`.
  `--dump-request` is sent when the CLI got `--dump-request`.
- `x0x stop` with `--api` or `--dump-request` (or when `x0xd` is absent or older
  than `x0x`, without `--for-good`) stays in the CLI and sends `POST /shutdown`.
  Local `x0x stop [--for-good]` runs `x0xd service stop` so supervisor detection
  and `--for-good` unloading share `src/lifecycle/service.rs`. Both binaries
  refuse `--for-good` together with `--api`.

## Finding x0xd

The CLI looks for `x0xd` (`x0xd.exe` first on Windows) in the directory of
the running `x0x`, then on `PATH`. If it finds none, `start` and `autostart`
(also `--repair`) fail with
`error: x0xd not found. Install it or ensure it's in the same directory as x0x.`
and exit code 1. The other commands use the standalone fallback (see below).

## Version probe

Before every lifecycle command the CLI runs `x0xd service --version` with
stdin closed and a 10 second limit.

- An `x0xd` with this contract prints one line,
  `x0xd <version> service-contract 1`, and exits 0.
- An older `x0xd` prints its plain version line, `x0xd <version>`, and exits
  0. It does not start the daemon, because it handles `--version` first.

The CLI then acts as follows:

| Probe result | CLI action |
|---|---|
| `service-contract 1` | Run the command. If the `x0xd` version is lower than the `x0x` version, first print `warning: x0xd <v> at <path> is older than x0x <v>. Install x0x and x0xd from the same release` to stderr. |
| plain `x0xd <version>` | Fail, exit 1: `error: x0xd <v> at <path> is too old for this x0x <v>: it has no `service` subcommand, ...`. The lifecycle command does not run. |
| another contract number | Fail, exit 1: `... speaks service contract <n>; this x0x <v> needs contract 1 ...`. |
| other output, non-zero exit, no exit in 10 s, or the file cannot run | Fail, exit 1, with a message that names the path. |

The three failure rows apply to `start` and `autostart` (also `--repair`).
For the four fallback commands, each failure row, and a missing `x0xd`, give
the standalone fallback.

The probe line is built and parsed by `x0x_api::service_contract`, so both
sides use one definition.

## Running the command

- Unix: the CLI replaces itself with `x0xd` (`exec`). Stdin, stdout, stderr,
  signals and the exit status are those of `x0xd`.
- Windows: the CLI starts `x0xd` as a child with inherited stdin, stdout and
  stderr, waits, and exits with the child's exit code (1 if there is none).
  While it waits, it ignores Ctrl-C; the child gets Ctrl-C from the shared
  console. `x0xd service start --foreground` also ignores Ctrl-C while its
  daemon child runs, so the daemon's exit code reaches the caller.

## Output and exit codes of x0xd service and x0xd admin

Stdout and stderr are the same bytes that the CLI printed before the split.

| Exit | Meaning |
|---|---|
| 0 | Success. |
| 1 | Failure. Stderr has `error: <message>`. For `doctor`, a failed check also exits 1, with `error: doctor detected failures`. |
| 2 | Failure whose message contains `not running` (stderr `error: <message>`), or a usage error from argument parsing. |
| other | `service start --foreground` only: the exit code of the daemon (for example 75 or 100, see #1588). |

`x0xd service --help`, and `--help` on each subcommand, print usage and exit
0.

## JSON

Only `doctor` with `--json` prints JSON. The full report is one pretty JSON
object on stdout:

```json
{
  "ok": true,
  "connectivity": { "status": "ok", "detail": "...", "evidence": {} },
  "key_health": { "status": "ok", "detail": "..." },
  "store_integrity": { "status": "ok", "detail": "..." },
  "upgrade": { "status": "ok", "detail": "..." },
  "supervisor": { "status": "ok", "detail": "...", "evidence": {} }
}
```

`status` is `ok`, `warn` or `fail`. `evidence` is optional. `ok` is false
when any check is `fail` (`supervisor` is additive and emits `ok` or `warn`,
so exit status is unchanged).

While `/health` reports `healthy` (or `ok`/`connected`) with `peers == 0` or
`send_ready_peers == 0` — typical for about the first minute after a restart
while the daemon warms up — `connectivity.status` is `warn` with a
`warming up: ...` detail. Top-level `ok` stays `true`, the exit code stays
`0`, and the JSON keys (`connectivity.{status,detail,evidence}`) are unchanged.
A `/health` body without `peers` and `send_ready_peers` stays `ok`.

## Standalone fallbacks (one release only)

Decision: David, 9 Dec 2026: "Keep standalone fallbacks for one release,
then remove them".

`x0x instances`, `x0x autostart --remove`, `x0x doctor` and
`x0x identity rebuild-revocation-store` keep a built-in copy of the
commands for one release. The fallbacks ship in the release that contains
crate split PR 7 (planned x0x 0.63). The next release removes them. When
the CLI finds no usable `x0xd` (none found, or the probe fails for any
reason in the table above), the CLI:

1. Prints one line to stderr:
   `warning: no usable x0xd found (<reason>); using the built-in x0x <command> fallback. This fallback will be removed in the next release.`
   `<reason>` is the error from finding or probing `x0xd`, on one line (for
   example `x0xd not found. Install it or ensure it's in the same directory
   as x0x.`). `<command>` is `instances`, `autostart --remove`, `doctor` or
   `identity rebuild-revocation-store`.
2. Runs the same code that `x0xd service` and `x0xd admin` run
   (`src/lifecycle/service.rs`, `src/lifecycle/admin.rs`) in its own
   process. Stdout and the exit code are those of the CLI before the split.
   Stderr is the warning line, then the stderr of the CLI before the split.

A too-old `x0xd` gets the fallback and not the refusal, because these four
commands do not use `x0xd`: before the split, the CLI ran them in its own
process with any `x0xd` installed. `start` and `autostart` (also
`--repair`) start `x0xd` or record it in a service definition, so they keep
the refusal.

The fallbacks are in `src/cli/commands/lifecycle_fallback.rs`. Their four
paths in `scripts/crate-direction-allowlist.txt` are a separate, temporary
group.

### Removal (the release after the one that contains PR 7)

The removal lands with crate split PR 8 (CLI move). It does this work:

- Delete `src/cli/commands/lifecycle_fallback.rs` and its group in
  `scripts/crate-direction-allowlist.txt`.
- Restore the minimal CLI `doctor` summary for a missing or unusable
  `x0xd` (`x0xd_doctor_failure` in commit 9551dece4).
- Remove this section. `instances`, `autostart --remove` and
  `identity rebuild-revocation-store` then fail as `start` does when
  `x0xd` is not usable.

PR 8 also moves `cli::commands::test_support::start_mock_server` to its new
home, resolves the post-branch `src/cli/commands/setup.rs` allowlist entry
(`crate::lifecycle::service`), and corrects the stale `src/cli/commands/daemon.rs` path in
`docs/adr/consolidated/A14-r01-health-updates-and-recovery.md`.

## Tests

- `tests/lifecycle_shim_contract.rs` runs the real `x0x` against a fake
  `x0xd` script: argv mapping, stdout and stderr passthrough, exit codes,
  the old-`x0xd` refusal, the older-version warning and the four standalone
  fallbacks (stdout, exit code and the stderr warning, with no `x0xd` and
  with an unusable `x0xd`).
- `tests/lifecycle_service_argv.rs` runs the real `x0xd`: the probe line,
  the help goldens and the usage-error exit code.
- `tests/golden/lifecycle/` holds the `--help` goldens of the shimmed CLI
  commands and of `x0xd service` and `x0xd admin`.
