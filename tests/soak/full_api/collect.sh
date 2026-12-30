#!/usr/bin/env bash
# Collect the XX-311 full-API soak results from the Lima VM soak-xx311 on studio1.
# Run this ON David's M5 (it reaches studio1 over ssh). Usage:
#   ./collect.sh              pull results, write SUMMARY.md, then stop the test instances and delete their scratch data
#   ./collect.sh --no-teardown   pull and summarise only (safe while the soak is still running)
#   ./collect.sh --force      tear down even if the soak has not written DONE
set -uo pipefail
MODE="${1:-}"
DEST="${DEST:-$HOME/soak311-xfer/soak-20261229-full-api}"   # on the M5; copy this folder to the box at /home/box/agent-data/projects/x0x/soak-20261229-full-api/ afterwards
HERE="$(cd "$(dirname "$0")" && pwd)"
VM='limactl shell soak-xx311 --'

vm() { ssh -o ConnectTimeout=15 studio1.local "limactl shell soak-xx311 -- bash -lc $(printf '%q' "$1")"; }

mkdir -p "$DEST/results"
echo "== pulling results"
ssh -o ConnectTimeout=15 studio1.local "limactl shell soak-xx311 -- tar -C /home/studio1.guest/soak-xx311 -czf - results 2>/dev/null" | tar -xzf - -C "$DEST" || { echo "pull failed"; exit 1; }
ssh -o ConnectTimeout=15 studio1.local "limactl shell soak-xx311 -- cat /home/studio1.guest/soak-xx311/run-meta.json" > "$DEST/run-meta.json" 2>/dev/null || rm -f "$DEST/run-meta.json"
vm 'cd ~/soak/src && git rev-parse HEAD; ~/soak/src/target/release/x0xd --version' > "$DEST/sha-under-test.txt" 2>&1
cp "$HERE/routes_code2.tsv" "$DEST/" 2>/dev/null || true
cp "$HERE/harness/soak.py" "$DEST/soak.py" 2>/dev/null || true

echo "== summary"
python3 "$HERE/summarize.py" "$DEST/results" "$DEST/routes_code2.tsv" "$DEST/SUMMARY.md" "$DEST/run-meta.json"

if [ "$MODE" = "--no-teardown" ]; then
  echo "== teardown skipped (--no-teardown)"
else
  if ! vm 'test -f ~/soak-xx311/results/DONE' && [ "$MODE" != "--force" ]; then
    echo "== soak has not written DONE; not tearing down (use --force to override)"; exit 2
  fi
  if vm 'pgrep -f "soak.py --conf" >/dev/null'; then
    echo "== soak.py still running; stopping it"
    vm 'pkill -f "soak.py --conf"; sleep 1; true'
  fi
  echo "== stopping test instances (only names soak-a-studio1, soak-b-studio1, soak-d-studio1)"
  vm 'cd ~/soak/harness && export SOAK_ROOT=$HOME/soak-xx311 SOAK_BIN=$HOME/soak/src/target/release; ./node.sh stop soak-a-studio1 18701 18801; ./node.sh stop soak-b-studio1 18702 18802; ./node.sh stop soak-d-studio1 18704 18804; sleep 2; pkill -f "node.sh restart soak-[abd]-studio1" || true'
  echo "== removing scratch data"
  vm 'cd ~/soak-xx311 && rm -rf soak-a-studio1 soak-b-studio1 soak-d-studio1 send-*.bin && ls -la ~/soak-xx311'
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
