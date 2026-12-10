#!/usr/bin/env bash
# train.sh — assemble release train N from approved exact heads and run
# the five local checks on the result (docs/release-train.md, section 7).
# Usage: train.sh <N> <approved-file> [--start-vm]
#   <approved-file>: one "<pr-number> <full-sha>" per line, in merge order.
# Environment: X0X_CI_HOME (default ~/x0x-ci); the train clone is $X0X_CI_HOME/train.
set -uo pipefail
N="${1:?Usage: train.sh <N> <approved-file> [--start-vm]}"
APPROVED="$(cd "$(dirname "${2:?approved file}")" && pwd)/$(basename "$2")"
START_VM="${3:-}"
X0X_CI_HOME="${X0X_CI_HOME:-$HOME/x0x-ci}"
HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$X0X_CI_HOME/train" || exit 1
mkdir -p "$X0X_CI_HOME/runs"
exec > "$X0X_CI_HOME/runs/train$N-build.out" 2>&1
while [ -d "$X0X_CI_HOME/.run.lock.d" ]; do sleep 30; done
git fetch -q origin main
git checkout -q -B "train$N-$(date +%Y-%m-%d)" origin/main || exit 1
while read -r pr sha _; do
  [ -z "${pr:-}" ] && continue
  case "$pr" in \#*) continue ;; esac
  git fetch -q origin "pull/$pr/head" || { echo "CONFLICT fetch-failed $pr"; echo "CI-EXIT 97"; exit 97; }
  [ "$(git rev-parse FETCH_HEAD)" = "$sha" ] || { echo "HEADMOVED $pr"; continue; }
  if git merge -q --no-ff -m "train$N: #$pr" "$sha"; then echo "IN $pr"
  else
    u=$(git diff --name-only --diff-filter=U | grep -v '^docs/adr/consolidated/index.json$' | tr '\n' ' ')
    if [ -z "$u" ]; then
      git checkout -q --ours docs/adr/consolidated/index.json && git add docs/adr/consolidated/index.json && git commit -q --no-edit && echo "IN-REPIN $pr"
    else
      echo "CONFLICT $pr: $u"; git merge --abort; continue
    fi
  fi
  python3 "$HERE/repin.py" && git add docs/adr/consolidated/index.json && { git diff --cached --quiet || git commit -q -m "train$N: repin after #$pr"; }
done < "$APPROVED"
python3 scripts/check-adr-consolidation.py >/dev/null 2>&1 || echo "WARN check-adr-consolidation failed"
echo "TRAIN $N $(git rev-parse HEAD) base $(git rev-parse origin/main)"
"$HERE/ci-local.sh" $START_VM "$(git rev-parse HEAD)" > "$X0X_CI_HOME/runs/train$N-ci.out" 2>&1
echo "CI-EXIT $?"
