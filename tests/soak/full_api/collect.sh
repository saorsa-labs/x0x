#!/usr/bin/env bash
# Collect full-API soak results from the Lima VM soak-xx311 on studio1. Run it on a machine that
# reaches studio1 over ssh.
#   ./collect.sh                 pull results, write SUMMARY.md, then stop the test instances, pull their x0xd.log files
#                                into DEST/logs and delete their scratch data (kept if the logs cannot be pulled)
#   ./collect.sh --no-teardown   pull and summarise only (safe while the soak is still running)
#   ./collect.sh --force         tear down even if the soak has not written DONE
# Environment: DEST (output folder), VM_ROOT, VM_SRC, VM_BIN, ENFORCE_RSS=1 (exit 3 unless the
# bounded-RSS assertion passes; teardown still runs).
set -uo pipefail
MODE="${1:-}"
case $MODE in ''|--no-teardown|--force) ;; *) echo "unknown mode: $MODE (expected --no-teardown or --force)" >&2; exit 2 ;; esac
[ $# -le 1 ] || { echo "expected at most one mode, got: $*" >&2; exit 2; }
DEST="${DEST:-$PWD/soak-$(date -u +%Y%m%d)-full-api}"
HERE="$(cd "$(dirname "$0")" && pwd)"
VM_HOME=/home/studio1.guest
VM_ROOT="${VM_ROOT:-$VM_HOME/soak-xx311}"
VM_SRC="${VM_SRC:-$VM_HOME/soak/src}"
VM_BIN="${VM_BIN:-$VM_SRC/target/soak-jemalloc/release}"
VM_HARNESS="$VM_SRC/tests/soak/full_api"

# `bash -lc` carries the whole command in its own argv, so every -f pattern below is written not to
# match its own text ([s]oak.py); otherwise pgrep finds, and pkill kills, the remote shell.
vm() { ssh -o ConnectTimeout=15 studio1.local "limactl shell soak-xx311 -- bash -lc $(printf '%q' "$1")"; }

mkdir -p "$DEST/results"
echo "== pulling results"
ssh -o ConnectTimeout=15 studio1.local "limactl shell soak-xx311 -- tar -C $VM_ROOT -czf - results 2>/dev/null" | tar -xzf - -C "$DEST" || { echo "pull failed"; exit 1; }
ssh -o ConnectTimeout=15 studio1.local "limactl shell soak-xx311 -- cat $VM_ROOT/run-meta.json" > "$DEST/run-meta.json" 2>/dev/null || rm -f "$DEST/run-meta.json"
vm "cd $VM_SRC && git rev-parse HEAD; $VM_BIN/x0xd --version" > "$DEST/sha-under-test.txt" 2>&1
cp "$HERE/routes_code2.tsv" "$DEST/" 2>/dev/null || true
cp "$HERE/soak.py" "$DEST/soak.py" 2>/dev/null || true

echo "== summary"
enforce=""
if [ "${ENFORCE_RSS:-0}" = 1 ]; then enforce=--enforce-rss; fi
python3 "$HERE/summarize.py" "$DEST/results" "$DEST/routes_code2.tsv" "$DEST/SUMMARY.md" "$DEST/run-meta.json" ${enforce:+"$enforce"}
summary_rc=$?
logs_rc=0

if [ "$MODE" = "--no-teardown" ]; then
  echo "== teardown skipped (--no-teardown)"
else
  if ! vm "test -f $VM_ROOT/results/DONE" && [ "$MODE" != "--force" ]; then
    echo "== soak has not written DONE; not tearing down (use --force to override)"; exit 2
  fi
  if vm 'pgrep -f "[s]oak.py --conf" >/dev/null'; then
    echo "== soak.py still running; stopping it"
    vm 'pkill -f "[s]oak.py --conf"; sleep 1; true'
  fi
  echo "== stopping test instances (only names soak-a-studio1, soak-b-studio1, soak-d-studio1)"
  vm "cd $VM_HARNESS && export SOAK_ROOT=$VM_ROOT SOAK_BIN=$VM_BIN; ./node.sh stop soak-a-studio1 18701 18801; ./node.sh stop soak-b-studio1 18702 18802; ./node.sh stop soak-d-studio1 18704 18804; sleep 2; pkill -f '[n]ode.sh restart soak-[abd]-studio1' || true"
  echo "== pulling daemon logs"
  mkdir -p "$DEST/logs"
  # Not `vm`: a login shell may print to stdout, which carries the archive here.
  pull_logs="cd $VM_ROOT && tar -czf - soak-[abd]-studio1/x0xd.log"
  ssh -o ConnectTimeout=15 studio1.local "limactl shell soak-xx311 -- bash -c $(printf '%q' "$pull_logs")" | tar -xzf - -C "$DEST/logs"
  logs_rc=$?
  if [ "$logs_rc" = 0 ]; then
    echo "== removing scratch data"
    vm "cd $VM_ROOT && rm -rf soak-a-studio1 soak-b-studio1 soak-d-studio1 send-*.bin && ls -la"
  else
    echo "== could not pull the daemon logs; scratch data kept in $VM_ROOT" >&2
  fi
  vm 'pgrep -af "soak-[abd]-studio1" || echo "no soak test instances running"'
fi

echo "== main daemons (should be unchanged)"
{
  echo "studio1 host x0xd:"
  ssh studio1.local 'ps -axo pid,lstart,command | grep "[x]0xd"'
  echo "VM x0xd processes:"
  vm 'ps -eo pid,lstart,cmd | grep "[x]0xd" || echo none'
} | tee "$DEST/main-daemons-check.txt"
echo "== done: $DEST"
[ "$logs_rc" = 0 ] || exit 1
exit "$summary_rc"
