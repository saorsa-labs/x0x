# 24-hour hostile-peer soak — release-candidate runbook

Run this against the 0.65 release-candidate `x0xd` before tagging. It answers:
does a cluster of well-behaved nodes keep working correctly, with bounded
memory / CPU / disk / bandwidth, for 24 hours while hostile peers continuously
break the protocol's rules?

This is a **development/operability gate**, not an authoritative release gate
like `just convergence-release`. Record its report alongside the convergence
receipt in the release notes.

## 0. Host

One Linux box, 4+ cores, 8+ GiB RAM, ~20 GiB free disk under an ext4 path
(never tmpfs `/tmp` — the data dirs and logs must survive). Passwordless
ability to `unshare --net` (root, or unprivileged user namespaces enabled).
Nothing else using the loopback ports the harness picks.

## 1. Build the release binaries on the RC commit

```bash
git -C x0x rev-parse HEAD            # record this — it goes in the report
cd x0x
cargo build --locked --release --features jemalloc --bin x0xd
cargo build --release --manifest-path tests/hostile/x0x-hostile-peer/Cargo.toml
sha256sum target/release/x0xd \
          tests/hostile/x0x-hostile-peer/target/release/x0x-hostile-peer
```

Release + jemalloc is mandatory: the memory slope is only meaningful on the
allocator the daemon ships with (A06 / #1172).

## 2. Launch the soak

```bash
cd tests/hostile
OUT=/var/tmp/x0x-hsoak/$(date +%Y%m%dT%H%M%S)
nohup python3 -m hsoak \
  --x0xd ../../target/release/x0xd \
  --hostile-peer x0x-hostile-peer/target/release/x0x-hostile-peer \
  --wire-hostile 3 \
  --out "$OUT" \
  --duration 24h --profile soak --isolation netns \
  --monitor-interval 30 \
  > "$OUT.out" 2>&1 &
echo "soak pid $! -> $OUT"
```

`--profile soak` is 2 hubs / 8 workers / 3 rogues; `--wire-hostile 3` adds
three wire peers on the backbone. On a busy box raise `--monitor-interval` to
60 to keep sampling cheap. The netns re-exec means every process is
loopback-only for the whole run.

## 3. While it runs

- `tail -f "$OUT/harness.log"` shows fault cycles and any isolation violation.
- `grep -c . "$OUT"/nodes/*/daemon.log` and `grep -iE 'panic|abort|SIGABRT|corrupt' "$OUT"/nodes/*/daemon.log` spot a dying daemon early.
- The harness writes `report.json`/`summary.md` only at the end; for a
  mid-run health check, read the newest samples with:
  `python3 -c "import json,glob;…"` against the daemon logs, or just watch RSS:
  `for p in $(pgrep -f 'x0xd --config'); do grep VmRSS /proc/$p/status; done`.

## 4. Read the result

```bash
sed -n '1,60p' "$OUT/summary.md"
jq '.verdict, (.gates[]|select(.status=="fail" or .status=="warn")|{name,status,detail})' "$OUT/report.json"
```

Pass criteria (hard gates — any failure is NO-GO for the RC):

- `isolation_no_public_peers` — the lab never reported an off-lab peer.
- `no_unexpected_exits`, `no_panics`, `no_sqlite_corruption` — no daemon died,
  panicked, aborted, OOMed, or corrupted its store.
- `dm_delivery` ≥ 0.98 to durable history; `group_convergence` and
  `kv_convergence` (exact bytes) pass.
- `memory_bounded` — worst honest-node anon-RSS slope over the trailing 50 %
  window ≤ 10 MB/h. (The gate is graded only once that window spans ≥ 30 min,
  which a 24 h run far exceeds.) `disk_bounded` ≤ 50 MiB/h, `fd_bounded`,
  `threads_bounded`.
- `fault.*` gates — stranger floods stay refused/queued and bounded, no
  post-removal leak, restarted workers rejoin.
- `wire_faults_tolerated` — the backbone hubs stayed up under the wire faults.

Warn gates (`no_watchdog_trips`, `log_cleanliness`, and the slope gates below
their window) are informational: investigate but they do not fail the run.

## 5. On failure

Everything needed to triage is under `$OUT`: `report.json` has every gate's
evidence, per-node resource series and fault observations; `nodes/<n>/daemon.log`
is each daemon's full log; `wire-*.log` is each peer's action trace.

`$OUT` also holds every node's secrets, so do not attach it as it is. The
harness never prints key material to its logs, but each node keeps under
`$OUT/nodes/<n>/`:

- `identity/`: the node's machine, agent and (if used) user keys;
- `data/`: its state, including the `api-token` file;
- `home/`: its home directory.

Leave those three out when you attach the run, for example:

```sh
tar -czf hsoak-run.tgz -C "$OUT" \
  --exclude='nodes/*/identity' --exclude='nodes/*/data' --exclude='nodes/*/home' .
```

This keeps `report.json`, every `nodes/<n>/daemon.log` and the
`wire-*.log` traces. To reproduce one scenario in minutes rather than hours,
re-run with `--duration 10m --profile dev` and the same seed.

## Tuning thresholds

Defaults live in `hsoak/report.py` (`Thresholds`). Override by editing that
dataclass or passing a stricter policy; the 10 MB/h anon-RSS slope and 50 MiB/h
disk slope are deliberately conservative starting points drawn from the #1172
soak baseline — tighten once a few clean 24 h runs establish the RC's real
steady-state.
