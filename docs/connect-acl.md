# x0x connect ACL — default-closed connectivity policy

The connect ACL controls which remote agents may request an outbound TCP connection through the local `x0xd` daemon. It is the policy engine for the Tailnet forwarder — the forwarder shipped in v0.29.0 (#183), so an enabled ACL authorizes live TCP forwards at runtime (inbound loopback targets only).

**Scope:** policy engine, startup validation, diagnostics, and runtime enforcement. An enabled ACL authorizes per-flow TCP forwards; a disabled or absent ACL denies every forward request at the gate.

The loopback SOCKS5 listener is separate daemon config. See [Daemon SOCKS listener](#daemon-socks-listener).

## Default behaviour

No connect ACL configured → connect is **disabled** for all agents. `ConnectPolicy::default()` is `Disabled`, so an embedder that builds `ServeOptions` without supplying a connect policy gets default-deny for free.

## ACL location

Default path:

- Linux: `/etc/x0x/connect-acl.toml`
- macOS: `/usr/local/etc/x0x/connect-acl.toml`

> **Named instances get their own default ACL path.** A daemon started with `--name <plane>` (for example `--name testnet`) resolves its default connect ACL from `connect-acl-<plane>.toml` (e.g. `/etc/x0x/connect-acl-testnet.toml`), not the shared `/etc/x0x/connect-acl.toml`, so co-located prod / testnet / `:443` daemons no longer silently arm each other from one policy file (#189). An unnamed daemon still uses the shared default — give it an explicit `--connect-acl` if you run more than one unnamed instance. `x0xd` logs the resolved connect-ACL path at startup.

Override for tests or non-default installs:

```bash
x0xd --connect-acl ./connect-acl.toml
```

Missing default ACL → connect is disabled, daemon starts normally.
A missing path supplied with `--connect-acl` → hard error, daemon exits.
A malformed ACL or any non-loopback target → hard error, daemon exits (or `--check` fails).

## Minimal ACL

```toml
[connect]
enabled = true

[[connect.allow]]
description = "ops-laptop"
agent_id = "<64-hex-agent-id>"
machine_id = "<64-hex-machine-id>"
targets = [
    "127.0.0.1:22",
    "127.0.0.1:5900",
    "[::1]:8080",
]
```

Each `[[connect.allow]]` entry grants the `(agent_id, machine_id)` pair access to the listed loopback targets. Matching is **exact**: `127.0.0.1:22` does not grant `[::1]:22`.

### `principal = "owner"` (ADR-0070 §1)

An entry may name the owner principal instead of an exact pair:

```toml
[[connect.allow]]
description = "any of my own machines"
principal = "owner"
targets = ["127.0.0.1:22"]
```

It matches any **owner-trusted** requester: the agent presents a valid, unexpired `AgentCertificate` signed by this install's owner (`user.key`), its machine holds a current owner enrollment (`/sync/devices`, ADR-0041), and neither the agent, the machine nor their binding is revoked. A `Blocked` contact is never owner-trusted. An install with no owner key never matches an owner entry.

- Owner trust **does not open connect by itself.** With no `principal = "owner"` entry, an owner-trusted peer is denied exactly as before. The shipped defaults contain no owner entry.
- Owner entries may list an inclusive loopback port range (`127.0.0.1:8000-8999` or `[::1]:8000-8999`). Pair entries stay exact host:port. No CIDR. In the Rust API, `ConnectOwnerEntry.targets` is `Vec<OwnerTarget>` (exact address or inclusive port range). Pair `ConnectAllowEntry.targets` stays `Vec<SocketAddr>`. David approved this break on 20 Oct 2026 at 18:50 BST.
- An owner entry must not also set `agent_id` or `machine_id`; an entry with neither a principal nor both ids, or with any other principal value, is a load-time error.
- Owner entries apply to the inbound stream gate and to attested `ForwardV2` forwards. The legacy `ForwardV1` path (`require_attestation = false`) matches exact pairs only.
- Owner entries can be added at runtime; see [Managing the ACL at runtime](#managing-the-acl-at-runtime-adr-0070-3).
- **Same-owner connect is opt-in (#2476).** Owner setup (`x0x user-id create`, `x0x setup`) never writes a `principal = "owner"` entry, so same-owner connect stays off until the owner chooses it. To let your own machines connect, first enable a connect ACL floor that lists the loopback targets you want, then add the owner entry, for example `x0x acl connect add '{"principal":"owner","targets":["127.0.0.1:22"]}'`. The floor must enable connect because overlay entries never turn a disabled plane on. Exec works the same way: see [docs/exec.md](exec.md).

### `principal = "grant"` (ADR-0070 §2)

An entry may name the share-grant principal:

```toml
[[connect.allow]]
description = "people I have shared an agent with"
principal = "grant"
targets = ["127.0.0.1:22"]
```

It matches a requester that holds a **current ShareGrant** for this daemon's agent whose `Connect { ports }` covers the requested target's port. The grant is owner-signed (`x0x grant issue`, below) and names a grantee user (every agent certified by that user) or a single agent.

- **Both must allow the target.** The entry lists the exact loopback target, and the grant lists its port. A grant for port 22 does not open `127.0.0.1:80`, even when a grant entry lists it; a grant entry without a matching grant opens nothing.
- **A grant never opens connect by itself.** With no `principal = "grant"` entry a grantee is denied. If the connect plane is disabled, a peer admitted only by a grant is refused at the stream gate, because that gate would otherwise be the only boundary.
- A grant counts only when it is signed by this install's owner, lists this daemon's agent, and is inside its `[not_before, expiry)` window. The requester's machine must be the agent's **authenticated** binding (the transport peer), as for owner trust. A revoked grant (`x0x grant revoke`, gossiped on `x0x.revocation.v3`), a revoked agent/machine/binding, and a `Blocked` contact all get nothing. Revocation takes effect at the next connection, without a restart.
- Grant entries apply to the inbound stream gate and to attested `ForwardV2` forwards, like owner entries. `ForwardV1` matches exact pairs only. A `principal = "grant"` entry or an exact-pair entry does not match an opener known only from evidence (#1107); only an owner entry does.
- A grant entry must not set `agent_id` or `machine_id`. Adding one through the API returns `409` on an install with no owner key.

## Managing the ACL at runtime (ADR-0070 §3)

The TOML file above is the **floor**. The daemon never rewrites it, and its entries cannot be removed through the API. The owner can add further entries through REST/CLI. They persist in a daemon-owned overlay file, `<data_dir>/acl/connect-overlay.json`. The effective ACL is the floor plus the overlay.

```bash
x0x acl connect list                       # floor (origin: file) + API (origin: api) entries, with ids
x0x acl connect add '{"principal":"owner","targets":["127.0.0.1:22"]}'
x0x acl connect add @entry.json            # or `-` for stdin
x0x acl connect rm api-0123456789abcdef    # API entries only; a file entry answers 409
x0x acl reload                             # re-read the TOML floor and the overlay
```

- **Authorization:** every `/acl/*` route requires the durable API token. Session tokens and rider tokens get `403`.
- **Validation:** the JSON body is the `[[connect.allow]]` entry schema, and it is checked by the same parser as the TOML file (`deny_unknown_fields`, loopback-only targets, principal rules). A port range is valid only on `principal = "owner"`. Invalid input returns `400` and nothing is written.
- **Owner and grant entries:** adding a `principal = "owner"` or `principal = "grant"` entry returns `409` on an install with no owner key, because such an install has no owner trust and holds no grants.
- **Disabled floor:** if the TOML floor disables connect (or the file is missing), adding an entry returns `409`. API entries never turn a plane on.
- **Reload:** `POST /acl/reload` (`x0x acl reload`) or `SIGHUP` re-reads the floor file and the overlay, then swaps the effective ACL atomically. The reload is rejected, and the last good ACL stays active, when the file or overlay is malformed or invalid, or when the reload would switch connect between enabled and disabled (that needs a restart). A rejected reload answers `422`. Its reason, plus the `reloads_ok`/`reloads_failed` counters, appears under `acl_reload` in `GET /diagnostics/connect`.
- **In-flight streams** keep the policy they were admitted under. Each new stream is gated against the current ACL.
- **The overlay only adds access.** The effective ACL is always floor ∪ overlay. There is no deny entry, and no overlay entry can narrow, override or remove a floor entry.
- **A malformed overlay does not stop the daemon.** Because the overlay only adds access, the daemon starts on the TOML floor alone, which can only withhold access. The bad file stays untouched on disk. The error is logged and appears under `acl_reload.overlay_error`, with `overlay_load_failures` counting such failures, in `GET /diagnostics/connect`. API writes answer `409` until the file is fixed (or moved aside) and a reload succeeds, so the broken file is never silently overwritten. A malformed floor still stops startup.
- **Overlay files** are written atomically (temp file in the same directory, fsync, rename, directory fsync) with mode `0600`, inside an `acl/` directory restricted to `0700`.

## Target validation rules

Every target is validated at **load time** — a bad target is a hard error that blocks daemon startup and fails `--check`. The rules:

1. **Numeric IP:port literals only.** `localhost:22` is rejected — name resolution is ambiguous and removes the resolver from the trusted computing base. Write `127.0.0.1:22` or `[::1]:22`.
2. **Port 0 is not a connectable target.**
3. **Loopback only.** `Ipv4Addr::is_loopback()` covers all of `127.0.0.0/8`; `Ipv6Addr::is_loopback()` covers exactly `::1`. Any other address (LAN, Internet, link-local) is rejected.
4. **IPv4-mapped IPv6** (`[::ffff:127.0.0.1]:22`) is rejected with an actionable message: write it as `127.0.0.1:PORT`.
5. **Pair and grant targets stay exact host:port.** `principal = "owner"` may use an inclusive loopback port range (`127.0.0.1:8000-8999` or `[::1]:8000-8999`). No CIDR anywhere. Use multiple entries for multiple exact targets.

## Owner sync is not subject to this list

The connect ACL does not decide owner sync between your own enrolled machines (`x0x sync enroll`). A machine with a current, verified owner enrollment can open an owner-sync stream even if no entry lists it. The stream carries owner sync only, and the session still needs proof of the owner key. The ACL still applies to every other stream from that machine, so owner sync does not open a forward.

To stop owner sync with a machine, remove it from the owner device set (`x0x sync revoke <MACHINE_ID>`). An ACL change does not stop it.

## Load-time warnings

These findings never refuse a policy. `x0xd` logs each one, and lists it in `acl_warnings` in `GET /diagnostics/connect`, at startup, on reload and after an API edit:

- An owner port range covers more than 1,024 ports.
- A target or range, in any entry, includes this daemon's own REST API or SOCKS port. The match is on the port number only, whatever the loopback address.
- On Unix, the ACL file is group- or world-writable.
- On Unix, the ACL file is reached through a symlink, at any path component, owned by a user other than root or the daemon's user.

`x0xd --check` does not report them.

## Security model

- The gate evaluates checks in this order: unverified sender → trust rejected → connect disabled → target not loopback (runtime defense-in-depth) → pair not in ACL → target not in entry. An unverified or untrusted peer learns nothing about whether connect is enabled or which targets exist.
- `deny_unknown_fields` is applied to `[connect]` and `[[connect.allow]]`: a misspelled key (`taregts`, `enable`) fails loudly rather than silently yielding a permissive policy.
- The `[connect]` section lives **inside the ACL file**, not in the daemon config TOML. The daemon config knows nothing about connect. This mirrors the exec ACL design.

## Agent identity granularity (#192)

The ACL is keyed on the exact `(agent_id, machine_id)` pair, but the inbound forward path receives the stream over a QUIC connection that cryptographically authenticates only the **machine** (the ant-quic `PeerId` == `MachineId`). The opener's `agent_id` is **not** transmitted on the wire — the `ForwardHeader` carries only `target_host` and `target_port`.

The inbound accept loop resolves the opener's agent identity from the identity discovery cache: it collects **every** `AgentId` whose `machine_id` matches the transport-authenticated peer. The connect gate then checks the ACL for **all** resolved agents and fails-closed if any is unauthorized:

- **Single agent on the machine (the common case):** the resolved set has one agent; the ACL enforces agent-granular authorization exactly as written.
- **Multiple agents on the machine:** the QUIC transport cannot prove which agent opened the stream, so the gate requires **every announced agent** on the machine to be authorized for the target. If any announced agent lacks authorization the forward is **denied** — see [Limitations](#limitations-announced-agents-only) for the residual window this leaves.

This is fail-closed by design. If you co-locate multiple agents on one machine and need forwards to work, authorize every agent for the same targets, or do not co-locate agents with different ACL requirements. **ForwardV2 attestation** (#204) lifts this restriction for V2-capable peers — see below.

### ForwardV2 agent attestation (#204)

ForwardV2 carries the opener's `agent_id` plus an ML-DSA-65 signature over the header bytes. At stream accept the inbound side:

1. Confirms the header names this machine as the recipient (`recipient_machine_id` binding — prevents replay to a different machine).
2. Checks the freshness window: `issued_at_ms` must be within `[now − 60s, now + 5s skew]` (prevents replay after the TTL).
3. Looks up the opener's `agent_id`: first in the discovery cache, then — on a miss — in the ADR 0089 evidence store; evidence-sourced admission requires all conditions in the [#1107 design note](../design/1107-forward-opener-evidence.md) and is for **owner trust only**: only a `principal = "owner"` entry that lists the target admits such an opener. An exact-pair entry or a grant entry does not, at admission or at the re-check of a live stream.
4. Confirms the agent is on the transport-authenticated machine (`machine_id` match).
5. Verifies the ML-DSA-65 signature against the looked-up key, checking that the key hashes to the claimed `agent_id` (binding).
6. Evaluates the attested agent's **real trust** via the contact store — a Blocked agent is denied (attestation complements, not replaces, the trust + ACL layers).
7. ACL-checks **that specific authenticated agent** — not every agent on the machine.

This eliminates **both** the multi-agent ambiguity **and** the unannounced-agent window: the opener proves its identity cryptographically, independent of whether its announcement has propagated. The signed bytes bind `target_host`, `target_port`, `opener_agent_id`, `recipient_machine_id`, and `issued_at_ms` under a versioned domain tag (`x0x-forward-v2-attestation.v2`) so a captured header cannot be replayed to a different recipient, target, or after the 60 s TTL window.

**Residual:** replay to the *same* recipient + target within the 60 s TTL is accepted. A per-connection channel binding would eliminate this but is not yet exposed by ant-quic.

### `[forward] require_attestation` (default: true)

When `require_attestation = true` (the default), inbound **ForwardV1** streams are **denied** — the unannounced-agent window stays closed. The outbound path opens ForwardV2 and does **not** fall back to V1; a peer that cannot handle V2 simply cannot forward. `ForwardV1` is **deprecated since 0.65** (#2476). Set `require_attestation = false` only for mixed-version deployments where pre-v0.30 peers must open inbound forwards; the daemon then logs a deprecation warning at startup:

```toml
[forward]
require_attestation = false
```

> **Note:** v0.29 peers cannot open inbound forwards to v0.30 defaults; flip the flag or upgrade.

### `[forward]` tunnel time limits (default: off)

`idle_timeout_secs` and `max_lifetime_secs` reset a tunnel that is idle for too long or has been open for too long. Both are off by default. See the tunnel limits in [the API reference](api-reference.md).

```toml
[forward]
idle_timeout_secs = 900
max_lifetime_secs = 86400
```

### Limitations: announced agents only (ForwardV1 path)

The ForwardV1 path (pre-#204) resolves the opener from the identity **discovery cache**. Under `require_attestation = true` (the default), V1 streams are denied outright. When `require_attestation = false`, the V1 path applies the multi-agent fail-closed (#192): every announced agent on the machine must be authorized. The residual window (an unannounced hostile agent) is only closed by ForwardV2 attestation.

**Attestation complements, not replaces, the ACL.** The ACL still controls which `(agent, machine, target)` triples are authorized; attestation proves *which* agent opened the stream so the ACL checks that specific agent rather than failing-closed on every announced agent.

## CLI

```bash
# Pre-flight validation (does not start the daemon).
x0xd --check --connect-acl ./connect-acl.toml

# View connect-ACL policy summary and allow/deny counters.
x0x diagnostics connect
```

## REST API

### `GET /diagnostics/connect`

Returns the [`ConnectDiagnosticsSnapshot`](../src/connect/diagnostics.rs):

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

`acl_summary.loaded_from` shows the daemon user's home directory as `~`. `acl_warnings` lists the [load-time warnings](#load-time-warnings) for the ACL in force.

When connect is enabled, `acl_summary.enabled` is `true`, the entry counts are populated, and `disabled_reason` is absent. The `streams_allowed` / `streams_denied` counters increment on each authorized or denied forward.

The `reconnect` block tracks bounded background redials for transport-dropped contacts and recent outbound DM peers, plus immediate post-disconnect bounded redial counters:

| Field | Meaning |
|-------|---------|
| `attempts` | Outbound redial attempts started (`path_used.attempted.direct + path_used.attempted.coordinated`) |
| `successes` | Redial attempts that established a connection (`path_used.established.*` sum) |
| `failures` | Redial attempts that failed, timed out, or terminated abnormally |
| `path_used.attempted` | Attempt counts by outbound dial strategy (`direct`, `coordinated`) |
| `path_used.established` | Success counts by established transport path (`direct`, `hole_punch`, `relay`, `coordinated`) |
| `peers_tracked` | Disconnected peers currently tracked in the backoff table |
| `in_flight` | Redial attempts currently executing |
| `bounded_redial.attempts` | Outbound dials started by the immediate post-disconnect bounded redial (`schedule_reconnect`); does not add to `reconnect.attempts` |
| `bounded_redial.successes` | Bounded-redial dials that returned a connection to the target peer; a bootstrap-cache dial also returns one when the peer is already connected; does not add to `reconnect.successes` |
| `bounded_redial.superseded` | Bounded-redial dials stopped before they returned (one-sided repair claim, redial task aborted because the peer connected, or daemon shutdown); counted as neither success nor failure |

The `denial_breakdown` map is keyed by `ConnectDenialReason` in `snake_case`:

| Key | Meaning |
|-----|---------|
| `unverified_sender` | Peer not cryptographically verified |
| `trust_rejected` | Trust decision was not Accept |
| `connect_disabled` | No connect ACL / policy Disabled |
| `target_not_loopback` | Requested target is not loopback (runtime defense-in-depth) |
| `agent_machine_not_in_acl` | (agent, machine) pair not in the ACL |
| `target_not_allowed` | Pair is in the ACL but target is not in its entry |
| `attestation_failed` | ForwardV2: missing/invalid signature, unknown agent key, or key↔id mismatch (#204) |
| `agent_not_on_machine` | ForwardV2: signature valid but the agent is not on the transport-authenticated machine (#204) |

## Pre-flight validation

```bash
x0xd --check --connect-acl ./connect-acl.toml
```

This validates TOML syntax, `deny_unknown_fields` constraints, agent/machine ID hex lengths, and the loopback-only target invariant — without starting the daemon.

Example output (valid ACL):

```
Configuration is valid
...
Connect ACL summary: ConnectAclSummary {
    enabled: true,
    loaded_from: "/path/to/connect-acl.toml",
    loaded_at_unix_ms: 1751500000000,
    allow_entry_count: 1,
    target_entry_count: 3,
    disabled_reason: None,
}
```

## Daemon SOCKS listener

The `[socks]` table is daemon config. It is not an entry in the connect ACL file.

The listener stays off until `listen` is set.

`listen` must be loopback (`127.0.0.0/8` or `::1`). Any other address is a hard load error: `x0xd` refuses to start. The listener itself also refuses that bind.

Authentication is RFC 1929 username/password. The password is the daemon API token, compared in constant time. The username is ignored. `NO AUTH` is refused with `0xFF`. A wrong token, or an empty or absent token, is refused before any ForwardV2 stream opens.

The listener accepts CONNECT only, to `<64-hex-agent-id>.x0x:port`. A denial from the peer connect gate is SOCKS `0x02`, and the target receives zero bytes.

`GET /streams` includes `socks_denied`, the count of those connect-gate denials. It also includes `socks_auth_failures`, the count of failed SOCKS logins and refused methods.

When the daemon stops, it closes live SOCKS tunnels.

```toml
[socks]
listen = "127.0.0.1:1080"
```

## See also

- ADR-0019: `docs/adr/0019-connect-acl-default-closed.md`
- T4 forwarder (runtime enforcement): issue #132
- Exec ACL (design precedent): `docs/exec.md`
