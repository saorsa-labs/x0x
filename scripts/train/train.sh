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
case "$START_VM" in ""|--start-vm) ;; *) echo "third argument must be --start-vm" >&2; exit 64 ;; esac
X0X_CI_HOME="${X0X_CI_HOME:-$HOME/x0x-ci}"
HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$X0X_CI_HOME/train" || exit 1
mkdir -p "$X0X_CI_HOME/runs"
exec > "$X0X_CI_HOME/runs/train$N-build.out" 2>&1
while [ -d "$X0X_CI_HOME/.run.lock.d" ]; do sleep 30; done
git fetch -q origin main || { echo "FETCH-FAILED origin main"; echo "CI-EXIT 98"; exit 98; }
git checkout -q -B "train$N-$(date +%Y-%m-%d)" origin/main || exit 1
while read -r pr sha _ || [ -n "${pr:-}" ]; do
  [ -z "${pr:-}" ] && continue
  case "$pr" in \#*) continue ;; esac
  git fetch -q origin "pull/$pr/head" || { echo "CONFLICT fetch-failed $pr"; echo "CI-EXIT 97"; exit 97; }
  [ "$(git rev-parse FETCH_HEAD)" = "$sha" ] || { echo "HEADMOVED $pr"; continue; }
  if git merge -q --no-ff -m "train$N: #$pr" "$sha"; then echo "IN $pr"
  else
    all=$(git diff --name-only --diff-filter=U)
    u=$(printf '%s\n' "$all" | grep -v -e '^docs/adr/consolidated/index.json$' -e '^$' | tr '\n' ' ')
    if [ -z "$all" ]; then
      echo "CONFLICT $pr: merge failed with no unmerged files"; git merge --abort 2>/dev/null; continue
    elif [ -z "$u" ]; then
      git checkout -q --ours docs/adr/consolidated/index.json && git add docs/adr/consolidated/index.json && git commit -q --no-edit && echo "IN-REPIN $pr"
    else
      echo "CONFLICT $pr: $u"; git merge --abort; continue
    fi
  fi
  python3 "$HERE/repin.py" && git add docs/adr/consolidated/index.json && { git diff --cached --quiet || git commit -q -m "train$N: repin after #$pr"; }
done < "$APPROVED"
python3 scripts/check-adr-consolidation.py || { echo "ADR-CHECK-FAILED"; echo "CI-EXIT 96"; exit 96; }
HEAD_SHA=$(git rev-parse HEAD)
echo "TRAIN $N $HEAD_SHA base $(git rev-parse origin/main)"
# ci-local.sh tests from its own clone; hand it the local train commits.
git -C "$X0X_CI_HOME/x0x" fetch -q "$X0X_CI_HOME/train" "+HEAD:refs/ci/train$N" || { echo "CI-EXIT 95"; exit 95; }
"$HERE/ci-local.sh" $START_VM "$HEAD_SHA" > "$X0X_CI_HOME/runs/train$N-ci.out" 2>&1
rc=$?
echo "CI-EXIT $rc"
exit "$rc"
