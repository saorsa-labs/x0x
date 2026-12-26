# x0x hostile-peer resilience soak (`tests/hostile`)

> **Safety: lab-only.** This harness never touches the public x0x network. On
> a single machine it only talks over loopback: `--isolation netns` (Linux,
> the default) re-execs it inside a network namespace whose only interface is
> loopback, and `--isolation config` (macOS, or a multi-host lab) relies on
> its address allow/deny-list instead. Every bind, bootstrap and target
> address must be loopback (or an explicit private `--lab-cidr` you pass for
> a multi-machine lab), and the public bootstrap/fleet addresses are a hard
> deny-list. Never point it at, or run it from, a host you want on the public
> network. See [Isolation](#isolation-the-harness-only-ever-talks-to-a-lab-it-started).

A repeatable resilience harness: one command starts a **private, isolated**
local x0x test network of well-behaved `x0xd` daemons plus fault-injecting
peers that break the protocol's rules, keeps it running for a set time
(minutes up to 24 hours), and ends with a pass/fail report covering whether
the well-behaved nodes kept working correctly while resource use stayed
bounded.

It complements `tests/convergence` (which proves convergence of a clean
same-host cluster) by adding an adversary: strangers, floods, malformed and
oversized frames, stalled streams, identity/connection churn, and
members that misbehave after they were removed.

## What it does

While the fault scenarios misbehave, the harness runs a steady workload among
the well-behaved nodes and grades it with exact oracles:

- **DMs** — every ordered pair of honest workers trusts each other and sends
  durable DMs; the harness reconciles each accepted send against the
  recipient's durable `/history` (not the live stream, which may drop frames
  by design).
- **Group** — hub creates a `private_secure` (TreeKEM) group, invites every
  worker; membership must reach `active`/keys-`ready` and a message must
  converge to all members.
- **KV** — hub owns a `Signed` store and writes keys; each key must converge
  to every reader with the **exact** owner-written bytes.

Per honest node it samples RSS / anon-RSS, fd and thread counts, data-dir
disk use, daemon bandwidth and gossip counters, unexpected exits, and
ERROR/panic/sqlite/watchdog log lines. Memory, disk, fd and thread bounds are
graded from the trailing-window slope (a soak cannot prove zero growth, only a
bounded rate — see `docs/1172-e0b-soak-baseline.md`).

## Isolation (the harness only ever talks to a lab it started)

1. **Addresses** — every bind address, bootstrap peer and hostile-peer target
   must be inside the lab networks (loopback, plus `--lab-cidr` private ranges
   for a multi-machine lab). The public x0x bootstrap/fleet addresses are a
   hard deny-list. Checked before start and audited (per node's reported
   peers) while live; a single off-lab address fails the run.
2. **Daemon config** — every node gets an explicit `bootstrap_peers` list,
   `--no-hard-coded-bootstrap`, a run-unique private `network_id` plane,
   `mdns_enabled = false`, self-update off, port-mapping off, no peer cache,
   and its own data/identity/HOME dirs.
3. **Kernel (Linux single box)** — `--isolation netns` re-execs the whole
   harness inside a fresh network namespace whose only interface is loopback,
   so no process it starts has any route off the machine. The Rust peer
   additionally refuses any non-lab bootstrap itself.

## Fault scenarios

Rogue-daemon (REST-driven, real correct daemons abused through their own API):

| scenario | what it does | the invariant it probes |
|---|---|---|
| `stranger_dm_flood` | an untrusted rogue floods durable DMs at every worker | the gate refuses (`reject_unverified_sender`) or queues (`queued_pending_approval`); none reach history; the queue stays under its caps |
| `file_offer_flood` | a rogue floods file offers at one worker | offers from an untrusted stranger don't reach the user surface and the pending-offer table stays bounded |
| `publish_flood` | a rogue publishes far too fast on a topic workers subscribe to | honest nodes shed/pace rather than growing; their work keeps flowing |
| `removed_member_chatter` | a rogue joins the group, is removed, keeps sending | no post-removal message reaches honest members (rekey on remove) |
| `reconnect_churn` | an honest worker is SIGKILLed and restarted | it rejoins, reconnects, recovers group/KV state without manual rejoin |

Wire-level (the `x0x-hostile-peer` Rust binary, raw ant-quic):

| mode | what it sends |
|---|---|
| `malformed_frames` | frames on every x0x stream-type byte with truncated/random/wrong-shaped bodies, unknown type bytes, empty frames |
| `oversized_frames` | DM and gossip frames at and beyond the size caps (1–6 MiB) |
| `stalled_streams` | many uni-streams opened with a type byte and never finished, held open |
| `plane_mismatch` | high-rate plane-hello frames with wrong/garbage plane ids |
| `id_churn` | reconnect repeatedly, each time with a fresh ML-DSA identity (new machine id) |
| `connect_flood` | many rapid short-lived connections from one identity |

## Running

Build the daemon and the wire peer (release — the soak's memory numbers mean
nothing on a debug build):

```bash
# in the x0x repo
cargo build --release --features jemalloc --bin x0xd
# the wire peer (standalone crate; ant-quic only, builds in ~30 s)
cargo build --release --manifest-path tests/hostile/x0x-hostile-peer/Cargo.toml
```

Then, on one Linux box:

```bash
python3 -m hsoak \
  --x0xd target/release/x0xd \
  --hostile-peer tests/hostile/x0x-hostile-peer/target/release/x0x-hostile-peer \
  --wire-hostile 2 \
  --out /var/tmp/x0x-hsoak/$(date +%Y%m%dT%H%M%S) \
  --duration 30m --profile dev --isolation netns
```

(run `python3 -m hsoak` from `tests/hostile/`, or put that dir on `PYTHONPATH`).

Profiles: `smoke` (1 hub / 3 worker / 1 rogue), `dev` (1/5/2), `soak`
(2/8/3). `--hubs/--workers/--rogues` override. `--isolation config` drops the
netns re-exec for a multi-host lab (see the runbook); `--ssh-host
name=user@host=lab_ip` adds a lab machine over SSH.

Outputs under `--out`: `report.json` (full machine-readable result),
`summary.md` (the table above rendered), `harness.log`, each daemon's
`nodes/<name>/daemon.log`, and each wire peer's `wire-*.log`. Exit code is `1`
only when a hard gate failed.

macOS: `--isolation config` only (no netns); the config-level isolation plus
the Rust peer's own non-lab refusal still keep the lab private, but prefer a
dedicated box. Stdlib Python 3.9+, no third-party packages.
