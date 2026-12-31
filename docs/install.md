# Install x0x

Use this when you are ready to install the `x0x` CLI and the `x0xd` daemon.

## Requirements

- Linux or macOS
- `sh`
- `curl` or `wget`
- `tar`
- outbound HTTPS access to GitHub releases

No root or sudo is required.

## Install

Download the installer and its published SHA-256 checksum, then check the download (latest release). The three lines are one `&&` chain, so a failed download or checksum stops there. Continue only if the check prints `install.sh: OK`:

```bash
curl -fsSLO https://github.com/saorsa-labs/x0x/releases/latest/download/install.sh &&
curl -fsSLO https://github.com/saorsa-labs/x0x/releases/latest/download/install.sh.sha256 &&
{ if command -v sha256sum >/dev/null 2>&1; then LC_ALL=C sha256sum -c install.sh.sha256; else LC_ALL=C shasum -a 256 -c install.sh.sha256; fi; }
```

Pinned release (replace `vX.Y.Z` with a release tag; `install.sh.sha256` is published beside it):

```bash
curl -fsSLO https://github.com/saorsa-labs/x0x/releases/download/vX.Y.Z/install.sh &&
curl -fsSLO https://github.com/saorsa-labs/x0x/releases/download/vX.Y.Z/install.sh.sha256 &&
{ if command -v sha256sum >/dev/null 2>&1; then LC_ALL=C sha256sum -c install.sh.sha256; else LC_ALL=C shasum -a 256 -c install.sh.sha256; fi; }
```

The checksum comes from the same release as `install.sh`, so it shows the download arrived intact. `install.sh` checks authenticity itself before it installs anything.

Review the verified script, then install and start the daemon:

```bash
cat install.sh
sh install.sh
```

## Useful install modes

Run these against the verified `install.sh` from the steps above.

Download and verify only; install nothing:

```bash
sh install.sh --verify-only
```

Install, start, and configure autostart:

```bash
sh install.sh --autostart
```

Install for a named instance:

```bash
sh install.sh --name alice
```

## What the installer does

The current installer:

1. Detects platform (`linux-x64-gnu`, `linux-x64-musl`, `linux-arm64-gnu`, `macos-x64`, `macos-arm64`); Linux x64 hosts older than glibc 2.39 (Debian 12, Ubuntu 22.04, RHEL 9) and musl hosts such as Alpine get the static `linux-x64-musl` build, and Linux aarch64 requires glibc 2.18+
2. Uses the tag baked into a release-attached `install.sh` (or, for an unstamped checkout, resolves the latest release tag through the GitHub API). Every file is
   then downloaded from that one tag. If the API is unreachable or
   rate-limited on an unstamped run, the install stops.
3. Checks the archive SHA-256 against the sidecar checksum.
4. When `gpg` is present, checks the GPG signature against the pinned
   Saorsa Labs release key (`CEB3506E7DCB8A2DD2D679E8EDDA4827D89C0F29`).
5. Reads the signed release manifest. The manifest `version` and `channel`
   must name a stable, non-prerelease release, and the version must equal
   the resolved tag with its leading `v` removed. The manifest's archive
   hash must also match the downloaded archive. This refuses a manifest
   from one release served for another. It is not downgrade protection:
   the `latest` tag comes from the unauthenticated GitHub API, so an
   older, genuinely-signed release replayed in full can still install.
   The updater refuses that (a newer-version check and a manifest age
   limit); `x0x upgrade --apply --now` keeps that protection, the
   installer does not replicate it.
6. Verifies the manifest's ML-DSA-65 signature with an `x0x` binary,
   before the archive is unpacked, and unpacks into a separate folder so
   archive entries cannot replace the files that were checked. The
   verifier is an already-installed `x0x` when available; on a first
   install, or with a pre-v0.46.5 `x0x` installed (the installer warns),
   it is the release's own binary, so `--verify-only` executes that
   release binary on those paths. A missing, invalid or unmatched check
   stops the install. An installed binary that cannot run also stops the
   install; remove it and re-run to repair. Without `gpg` on those
   fallback paths, the downloaded binary verifies its own manifest, so
   the check does not bind the release to a key you already trust.
7. Installs both `x0x` and `x0xd` into `~/.local/bin`
8. Ensures the shared x0x data directory exists
9. Starts the daemon
10. Optionally configures autostart (`--autostart`)

## Release-key rotation

The ML-DSA key the verifier checks is compiled into the `x0x` binary. If the
Saorsa Labs release key is ever rotated, an already-installed `x0x` keeps the
old key, refuses every manifest signed with the new one, and the installer
stops — the updater has the same limit, by design. To install across a
rotation, remove the installed CLI first (`~/.local/bin/x0x` on Linux/macOS,
`%LOCALAPPDATA%\x0x\bin\x0x.exe` on Windows) so the downloaded binary does
the check, and have `gpg` present so the pinned GPG signature stays the
independent anchor.

## Installed locations

### Binaries

- `~/.local/bin/x0x`
- `~/.local/bin/x0xd`

### Daemon data directories

Default instance:

- macOS: `~/Library/Application Support/x0x/`
- Linux: `${XDG_DATA_HOME:-~/.local/share}/x0x/`

Named instance `alice`:

- macOS: `~/Library/Application Support/x0x-alice/`
- Linux: `${XDG_DATA_HOME:-~/.local/share}/x0x-alice/`

These directories may contain:

- `api.sock` — the daemon's `0600` local API Unix socket (macOS/Linux; Windows uses `\\.\pipe\x0x-api-<hash>`)
- `api.port` — the daemon's bound loopback TCP API address (for browsers and `--api`)
- `logs/x0xd.log` — the daemon log, rotated at 16 MiB (a systemd service logs to the journal instead)
- `x0xd.log` — stderr of a daemon that the installer or macOS autostart started
- daemon-managed state such as contacts, groups, and caches

When upgrading via `cargo install` or `brew upgrade`, install matching `x0x` and `x0xd` binaries and run `x0x restart` (and `x0x --name <name> restart` for any named instances) so the running daemon serves the local API socket/pipe.

### Identity material

By default, x0x identity keys are stored in:

- `~/.x0x/machine.key`
- `~/.x0x/agent.key`
- `~/.x0x/user.key` (optional, opt-in)
- `~/.x0x/agent.cert` (optional, only when user identity is configured)

A named instance keeps its keys in a sibling directory of the default one:

- Named instance `alice`: `~/.x0x-alice/` (with `X0X_HOME` set, `.x0x-alice`
  is next to the `X0X_HOME` directory)

So each named instance has two directories: its keys in `~/.x0x-<name>/` and
its data in the data directory `x0x-<name>/` (see above).

## PATH note

If `~/.local/bin` is not already on your `PATH`, the installer prints a command to add it:

```bash
export PATH="$HOME/.local/bin:$PATH"
```

Add that to `~/.bashrc`, `~/.zshrc`, or your shell profile if needed.

## Starting after install

Start the default daemon:

```bash
x0x start
```

Or run the daemon directly:

```bash
x0xd
```

Start a named instance:

```bash
x0x start --name alice
# or
x0xd --name alice
```

## Verify readiness

Health check:

```bash
x0x health
```

Or directly with `curl`. `/health` needs no token, but the daemon's API address is whatever it wrote to `api.port` (an `IP:port`, not always `127.0.0.1:12700`). The data directory differs by platform:

```bash
case "$(uname)" in
  Darwin) DATA_DIR="$HOME/Library/Application Support/x0x" ;;
  *)      DATA_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/x0x" ;;
esac
```

```bash
curl -sf "http://$(cat "$DATA_DIR/api.port")/health"
```

`/status` needs the durable API token from `api-token`:

```bash
curl -fsS -H "Authorization: Bearer $(cat "$DATA_DIR/api-token")" "http://$(cat "$DATA_DIR/api.port")/status"
```

For a named instance, replace `x0x` in `DATA_DIR` with `x0x-<name>`. Prefer the CLI when you can: `x0x health` and `x0x status` find the address and token themselves.

For the full verification flow, see [verify.md](verify.md).

## Autostart behavior

`--autostart` configures a user-level service:

- Linux: systemd user service (sets `RestartPreventExitStatus=78` so `x0xd` exit `78` on an `owner.json`/`user.key` mismatch stops instead of crash-looping; re-run `x0x autostart` to refresh an existing `X0X_TEMPLATE_VERSION=1` user unit while keeping custom `Environment` / `EnvironmentFile` lines)
- macOS: launchd user agent (`KeepAlive` has no exit-status exclusion, so launchd still restarts on exit `78`)

On Linux hosts without a running systemd user session (such as containers or WSL without systemd), `install.sh --autostart` warns, prints the manual start command, and finishes cleanly while leaving `x0xd` running.

You can also configure this later with:

```bash
x0x autostart
```

Remove autostart with:

```bash
x0x autostart --remove
```

## Named instances

You can run multiple independent local daemons on one machine.

Example:

```bash
x0x start --name alice
x0x start --name bob

x0x --name alice health
x0x --name bob status
x0x instances
```

Each named instance has **two** directories. Both belong to the identity:

| Directory (Linux) | Contents |
|---|---|
| `~/.x0x-alice/` | Keys: `machine.key`, `agent.key`, and `agent.cert` if present |
| `${XDG_DATA_HOME:-~/.local/share}/x0x-alice/` | Data: `api.sock` (Unix), `api.port`, `api-token`, contacts, groups, stores, history |

To back up, move or remove one instance:

1. Stop it: `x0x stop --name alice`, and wait for the `x0xd` process to exit (`x0x stop` returns before shutdown finishes).
2. Copy, move or delete **both** directories.

If you delete only the data directory, the keys stay. The next
`x0x start --name alice` starts with the **same** agent ID and empty data.
To get a new agent ID, also delete the keys directory.

To purge **one** named instance (stops `alice` and removes only `alice`'s two
directories, keeping the default instance, other named instances, and binaries;
if the single autostart job is configured for `alice`, it is also removed
before stopping `alice` so the service manager does not restart it):

```bash
x0x --name alice purge
```

`x0x purge` without `--name` stops the default daemon and every named instance,
removes autostart and any harness hooks from older versions, deletes **all** instances' keys and data,
and removes the `x0x` and `x0xd` binaries.

## Next step

Inbound DMs deliver immediately only from same-owner agents, `Trusted` contacts, or senders granted DM access via a `"dm"` share grant. A first DM (up to 48 KiB over gossip, 64 KiB over direct QUIC) from another sender with a verified owner certificate is held in the recipient's DM requests queue for approval (`queued_pending_approval`; the sender still gets `403 recipient_rejected`; inspect with `x0x direct requests list` and deliver once with `x0x direct requests accept <id>`, or trust for future DMs with `--trust-sender true`). A DM from an ownerless sender is refused (`reject_unverified_sender`). That includes a fresh agent after `x0x setup`, because owner keys are not announced by default; the sender can announce one with `x0x announce --include-user --consent`, or the recipient can run `x0x trust set <agent-id> trusted`. To let another owner's agent DM you directly, grant DM access with `x0x grant issue` (`"caps": ["dm"]`; see [Sharing agents with other humans](../README.md#6-sharing-agents-with-other-humans)).

After installation, run:

- `x0x setup` to connect the AI agent CLIs on this computer (owner key, enrolment and a test message, plus opt-in `--integrate` / `--remove-integrations` for tool skills and MCP; see the [README](../README.md#connect-the-ai-agents-on-this-computer))
- [verify.md](verify.md) for step-by-step validation
- [api.md](api.md) for the quick endpoint map
- [api-reference.md](api-reference.md) for the full REST and WebSocket reference
