#!/usr/bin/env bash
# Usage: run-with-resources.sh [--memory-max SIZE] -- command ...
#
# Print memory, disk and kernel OOM lines to stdout every 30 s while the
# command runs. A lost hosted runner uploads no artifact, so the live step log
# is the only evidence it leaves.
#
# With --memory-max, run the command in a systemd user scope with that limit.
# The OOM killer then takes the largest test process, not Runner.Worker.
set -euo pipefail

memory_max=
if [[ ${1:-} == --memory-max ]]; then
  memory_max=${2:?missing --memory-max value}
  shift 2
fi
[[ ${1:-} == -- && $# -gt 1 ]] || { echo 'usage: run-with-resources.sh [--memory-max SIZE] -- command ...' >&2; exit 2; }
shift

interval=${X0X_RESOURCE_INTERVAL_SECONDS:-30}
state=$(mktemp -d "${RUNNER_TEMP:-/tmp}/x0x-resources-XXXXXX")

sample() {
  local cgroup
  echo "[resources $(date -u +%H:%M:%S)] $(awk '/^(MemTotal|MemAvailable|SwapTotal|SwapFree):/ {printf "%s%dMiB ", $1, $2/1024}' /proc/meminfo)load=$(cut -d' ' -f1-3 /proc/loadavg)"
  df -h / | awk 'NR == 2 {print "[resources] disk used=" $3 " free=" $4 " (" $5 ")"}'
  if [[ -s $state/cgroup ]]; then
    cgroup=$(<"$state/cgroup")
    if [[ -r $cgroup/memory.current ]]; then
      echo "[resources] test cgroup current=$(($(<"$cgroup/memory.current") / 1048576))MiB max=$(<"$cgroup/memory.max") $(grep -E '^oom_kill ' "$cgroup/memory.events")"
    fi
  fi
  sudo -n dmesg 2>/dev/null | grep -iE 'out of memory|oom-kill|killed process' | tail -n 3 | sed 's/^/[dmesg] /'
}

# shellcheck disable=SC2329 # invoked in the background below
sampler() {
  set +e
  local nap=
  trap 'kill "$nap" 2>/dev/null; exit 0' TERM
  while true; do
    sample 2>/dev/null
    sleep "$interval" >/dev/null 2>&1 &
    nap=$!
    wait "$nap"
  done
}

wrapper=()
if [[ -n $memory_max ]]; then
  # OOMPolicy=continue: the scope default (stop) would end the whole run on the
  # first OOM kill, and nextest could not name the test.
  scope=(systemd-run --user --scope --quiet -p "MemoryMax=$memory_max" -p OOMPolicy=continue --)
  # shellcheck disable=SC2016 # expanded by the inner shell
  cgroup_dir='/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)'
  export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
  if [[ -n ${GITHUB_ACTIONS:-} && ! -S $XDG_RUNTIME_DIR/bus ]]; then
    sudo -n loginctl enable-linger "$(id -un)" || true
    for _ in {1..10}; do
      if [[ -S $XDG_RUNTIME_DIR/bus ]]; then break; fi
      sleep 1
    done
  fi
  # systemd accepts MemoryMax even where the user manager has no memory
  # controller, so read the limit back.
  applied=$(command -v systemd-run >/dev/null && "${scope[@]}" bash -c "cat $cgroup_dir/memory.max" 2>&1) || true
  if [[ $applied =~ ^[0-9]+$ ]]; then
    echo "[resources] test cgroup limit: $applied bytes"
    # shellcheck disable=SC2016
    wrapper=("${scope[@]}" bash -c "echo $cgroup_dir"' > "$0"; exec "$@"' "$state/cgroup")
  else
    echo "::warning::no memory cgroup limit (${applied:-systemd-run not found}); an OOM kill can take the runner"
  fi
fi

sampler &
sampler_pid=$!
status=0
${wrapper[@]+"${wrapper[@]}"} "$@" || status=$?
kill "$sampler_pid" 2>/dev/null || true
wait "$sampler_pid" 2>/dev/null || true
sample 2>/dev/null || true
exit "$status"
