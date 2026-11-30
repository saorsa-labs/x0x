#!/usr/bin/env bash
# Isolated launchd acceptance for a launcher-bound job (#1379).
#
# Loads a throwaway job (its own label, plist and roots in a temporary
# directory) into this user's GUI domain. The job runs the given
# x0x-launcher in the trial form, which runs a fake daemon. Nothing of the
# real `com.saorsalabs.x0xd` job, the real data directories or x0xd is
# touched. The cases check:
#   1. a daemon that ends on SIGTERM is stopped at once by `bootout`, with
#      its process group;
#   2. ExitTimeOut: a daemon that ignores SIGTERM is SIGKILLed only after
#      the job's ExitTimeOut (25 s here), not launchd's 20 s default, and
#      its group goes with it;
#   3. when the job's main process (the launcher) is SIGKILLed, launchd
#      ends the rest of its process group (a child that ends on SIGTERM).
#   4. a missing daemon path is waited for: launchd starts the launcher
#      once, and the daemon runs as soon as its path exists (#1379).
# It also reports a measured limit (18 Nov 2026, macOS 27): launchd's
# process-group cleanup sends SIGTERM only, so a group member that ignores
# SIGTERM outlives both `bootout` and a crash of the main process. The
# script kills such a survivor itself.
#
# Usage: scripts/ci/macos-launchd-acceptance.sh /abs/path/x0x-launcher
set -euo pipefail

launcher=${1:?usage: $0 /abs/path/x0x-launcher}
[[ "$launcher" = /* && -x "$launcher" ]] || { echo "launcher must be an absolute executable" >&2; exit 64; }
[[ "$(uname)" = Darwin ]] || { echo "macOS only" >&2; exit 64; }

domain="gui/$(id -u)"
work=$(cd "$(mktemp -d)" && pwd -P)
chmod 700 "$work"
label="com.saorsalabs.x0x-acceptance.$$"
plist="$work/$label.plist"
pids="$work/pids"
cleanup() {
    launchctl bootout "$domain/$label" >/dev/null 2>&1 || true
    if [[ -f "$pids" ]]; then
        read -r main child <"$pids" || true
        kill -9 "${main:-}" "${child:-}" 2>/dev/null || true
    fi
    rm -rf "$work"
}
trap cleanup EXIT

# The fake daemon records its pid and a child's, then waits.
# MAIN_IGNORES_TERM / CHILD_IGNORES_TERM make either ignore SIGTERM.
daemon="$work/x0xd"
cat >"$daemon" <<'EOF'
#!/bin/bash
[[ "${MAIN_IGNORES_TERM:-0}" = 1 ]] && trap '' TERM
( if [[ "${CHILD_IGNORES_TERM:-0}" = 1 ]]; then trap '' TERM; else trap - TERM; fi
  while :; do sleep 1; done ) &
echo "$$ $!" >"$PIDS"
while :; do sleep 1; done
EOF
chmod 755 "$daemon"
config="$work/config.toml"
printf 'data_dir = "%s"\n' "$work" >"$config"

write_job() { # main_ignores_term child_ignores_term exit_timeout [daemon]
    cat >"$plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key><string>$label</string>
    <key>ProgramArguments</key>
    <array>
        <string>$launcher</string>
        <string>--host-root</string><string>$work</string>
        <string>--instance</string><string>acceptance</string>
        <string>--</string>
        <string>${4:-$daemon}</string>
        <string>--config</string><string>$config</string>
    </array>
    <key>EnvironmentVariables</key>
    <dict>
        <key>PIDS</key><string>$pids</string>
        <key>MAIN_IGNORES_TERM</key><string>$1</string>
        <key>CHILD_IGNORES_TERM</key><string>$2</string>
    </dict>
    <key>KeepAlive</key><true/>
    <key>ExitTimeOut</key><integer>$3</integer>
    <key>StandardErrorPath</key><string>$work/stderr.log</string>
</dict>
</plist>
EOF
}

alive() { kill -0 "$1" 2>/dev/null; }

run_case() { # name main_ignores child_ignores exit_timeout min_secs max_secs
    local name=$1
    rm -f "$pids"
    write_job "$2" "$3" "$4"
    launchctl bootstrap "$domain" "$plist"
    for _ in $(seq 50); do [[ -s "$pids" ]] && break; sleep 0.2; done
    [[ -s "$pids" ]] || { echo "FAIL $name: the daemon did not start"; cat "$work/stderr.log" 2>/dev/null; exit 1; }
    read -r main child <"$pids"
    if ! alive "$main" || ! alive "$child"; then echo "FAIL $name: daemon not running"; exit 1; fi
    local start end elapsed
    start=$(date +%s)
    launchctl bootout "$domain/$label"
    for _ in $(seq 300); do
        alive "$main" || alive "$child" || break
        sleep 0.1
    done
    end=$(date +%s)
    elapsed=$((end - start))
    if alive "$main" || alive "$child"; then
        echo "FAIL $name: process group survived bootout (main=$main child=$child)"
        exit 1
    fi
    if (( elapsed < $5 || elapsed > $6 )); then
        echo "FAIL $name: stopped after ${elapsed}s, expected ${5}-${6}s"
        exit 1
    fi
    echo "PASS $name: group gone after ${elapsed}s"
}


start_job() { # main_ignores child_ignores exit_timeout
    rm -f "$pids"
    write_job "$1" "$2" "$3"
    launchctl bootstrap "$domain" "$plist"
    for _ in $(seq 50); do [[ -s "$pids" ]] && break; sleep 0.2; done
    [[ -s "$pids" ]] || { echo "FAIL: the daemon did not start"; cat "$work/stderr.log" 2>/dev/null; exit 1; }
    read -r main child <"$pids"
}

crash_case() { # name child_ignores -> prints whether the child survived
    start_job 0 "$2" 25
    kill -9 "$main"
    sleep 3
    if alive "$child"; then
        kill -9 "$child" 2>/dev/null || true
        survived=1
    else
        survived=0
    fi
    launchctl bootout "$domain/$label" >/dev/null 2>&1 || true
    sleep 1
    read -r main child <"$pids" || true
    kill -9 "$main" "$child" 2>/dev/null || true
}

limit_case() { # bootout with a child that ignores SIGTERM
    start_job 0 1 25
    launchctl bootout "$domain/$label"
    sleep 3
    if alive "$child"; then
        kill -9 "$child" 2>/dev/null || true
        echo "LIMIT bootout: a group member that ignores SIGTERM survived (killed by this script)"
    else
        echo "LIMIT bootout: not observed (the member was ended)"
    fi
}

run_case "term-stops-at-once" 0 0 60 0 5
run_case "exit-timeout-honoured" 1 0 25 24 32
crash_case "crash-ends-group" 0
(( survived == 0 )) || { echo "FAIL crash-ends-group: a child that ends on SIGTERM survived the launcher's crash"; exit 1; }
echo "PASS crash-ends-group: launchd ended the group when the launcher was SIGKILLed"
crash_case "crash-limit" 1
if (( survived == 1 )); then
    echo "LIMIT crash: a group member that ignores SIGTERM survived the launcher's crash (killed by this script)"
else
    echo "LIMIT crash: not observed (the member was ended)"
fi
limit_case

# A daemon path that does not exist yet (a volume not mounted, a package
# being replaced). The launcher waits for it instead of exiting into
# launchd's KeepAlive restart loop.
missing_case() {
    local name=missing-daemon-waits
    rm -f "$work/stderr.log" "$pids"
    rm -rf "$work/later"
    write_job 0 0 25 "$work/later/x0xd"
    launchctl bootstrap "$domain" "$plist"
    sleep 30
    local starts
    starts=$(grep -cE 'is missing|cannot exec' "$work/stderr.log" 2>/dev/null || true)
    [[ "${starts:-0}" = 1 ]] || { echo "FAIL $name: launchd started the launcher ${starts:-0} times in 30 s"; cat "$work/stderr.log" 2>/dev/null; exit 1; }
    mkdir -p "$work/later"
    cp "$daemon" "$work/later/x0xd"
    for _ in $(seq 400); do [[ -s "$pids" ]] && break; sleep 0.2; done
    [[ -s "$pids" ]] || { echo "FAIL $name: the daemon did not start once its path existed"; cat "$work/stderr.log" 2>/dev/null; exit 1; }
    launchctl bootout "$domain/$label" >/dev/null 2>&1 || true
    echo "PASS $name: one launcher start in 30 s; the daemon ran once its path existed"
}
missing_case

# Enabled launcher capability check and final-refusal hold under launchd (#1379).
caps=$("$launcher" --capabilities)
echo "$caps" | grep -qx 'trial-v1' || { echo "FAIL capabilities: expected trial-v1, got '$caps'"; exit 1; }
echo "PASS capabilities: trial-v1 advertised"

refusal_hold_case() {
    local name=refusal-hold
    local hold_root="$work/hold-root"
    mkdir -p "$hold_root"
    chmod 700 "$hold_root"
    local hold_config="$hold_root/config.toml"
    printf 'data_dir = "%s"\n' "$hold_root" >"$hold_config"
    printf 'not-valid-json' >"$hold_root/upgrade-journal.json"
    chmod 600 "$hold_root/upgrade-journal.json"
    local anchor="$work/hold.anchor.json"
    printf '{"schema":1,"record_kind":"plan_anchor","daemon_target":"%s","cli_target":"%s","participants":[{"instance_id":"acceptance","data_root":"%s"}]}\n' \
        "$daemon" "$daemon" "$hold_root" >"$anchor"
    chmod 600 "$anchor"
    rm -f "$work/stderr.log" "$pids"
    cat >"$plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key><string>$label</string>
    <key>ProgramArguments</key>
    <array>
        <string>$launcher</string>
        <string>--host-root</string><string>$hold_root</string>
        <string>--instance</string><string>acceptance</string>
        <string>--plan-anchor</string><string>$anchor</string>
        <string>--</string>
        <string>$daemon</string>
        <string>--config</string><string>$hold_config</string>
    </array>
    <key>EnvironmentVariables</key>
    <dict>
        <key>PIDS</key><string>$pids</string>
    </dict>
    <key>KeepAlive</key><true/>
    <key>ExitTimeOut</key><integer>25</integer>
    <key>StandardErrorPath</key><string>$work/stderr.log</string>
</dict>
</plist>
EOF
    launchctl bootstrap "$domain" "$plist"
    local refusal="$hold_root/launcher-refusal.json"
    for _ in $(seq 50); do [[ -s "$refusal" ]] && break; sleep 0.2; done
    [[ -s "$refusal" ]] || { echo "FAIL $name: refusal record not written"; cat "$work/stderr.log" 2>/dev/null; exit 1; }
    [[ ! -s "$pids" ]] || { echo "FAIL $name: daemon started despite corrupt journal"; exit 1; }
    launchctl bootout "$domain/$label" >/dev/null 2>&1 || true
    echo "PASS $name: corrupt journal held quietly with launcher-refusal.json and daemon not started"
}
refusal_hold_case
echo "PASS launchd acceptance ($label)"
