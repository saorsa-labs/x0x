#!/usr/bin/env bash
# Signed rejoin (#2986) between this checkout and a released x0xd: every role
# of the old daemon, both planes, both races, and the leaver as an admin and
# as a plain member. 24 runs of three real daemons each, on 127.0.0.1 only.
#
# usage: tests/mixed_version/run.sh <new-bin-dir> <work-dir> [old-bin-dir]
#   new-bin-dir  holds the x0xd to test (cargo build --release --bin x0xd)
#   work-dir     must not exist; gets one directory per run with its logs
#   old-bin-dir  holds the old x0xd; fetched from GitHub if left out
#
# OLD_VERSION (v0.73.0), JOBS (4) and PORT (26000) can be set. Linux only.
# Exit status 0 means every run passed. See tests/AGENTS.md for the known
# failures against v0.73.0.
set -euo pipefail

if [ $# -lt 2 ] || [ $# -gt 3 ]; then
    sed -n '2,13s/^# \{0,1\}//p' "$0"
    exit 2
fi
[ "$(uname -s)" = Linux ] || { echo "Linux only" >&2; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
new=$(cd "$1" && pwd)
mkdir "$2"
work=$(cd "$2" && pwd)
version=${OLD_VERSION:-v0.73.0}

if [ $# -eq 3 ]; then
    old=$(cd "$3" && pwd)
else
    case $(uname -m) in
        aarch64) name=x0x-linux-arm64-gnu.tar.gz ;;
        x86_64) name=x0x-linux-x64-gnu.tar.gz ;;
        *) echo "no $version build for $(uname -m)" >&2; exit 2 ;;
    esac
    old=$work/$version
    mkdir "$old"
    for file in "$name" "$name.sha256"; do
        curl -fsSL -o "$old/$file" \
            "https://github.com/saorsa-labs/x0x/releases/download/$version/$file"
    done
    want=$(awk '{print $1; exit}' "$old/$name.sha256")
    echo "$want  $old/$name" | sha256sum -c -
    tar -xzf "$old/$name" -C "$old"
    old=$(dirname "$(find "$old" -type f -name x0xd | head -n 1)")
fi
for dir in "$new" "$old"; do
    [ -x "$dir/x0xd" ] || { echo "no x0xd in $dir" >&2; exit 2; }
done

port=${PORT:-26000}
runs=0
: > "$work/runs.txt"
for b_role in admin member; do
    for role in chosen handling member; do
        for plane in public_open public_request_secure; do
            for race in 1 2; do
                echo "$b_role $new $old $work $role $plane $race $port" >> "$work/runs.txt"
                port=$((port + 20))
                runs=$((runs + 1))
            done
        done
    done
done
# A failed run makes xargs return 123. The summary below decides the result.
xargs -P "${JOBS:-4}" -L 1 bash -c \
    'here=$0; export B_ROLE=$1; shift; exec python3 -I "$here/rejoin.py" "$@"' "$here" \
    < "$work/runs.txt" > "$work/all.log" 2>&1 || true

grep -hE '\] +[0-9.]+ (PASS|FAIL)' "$work/all.log" | sort || true
passed=$(grep -cE '\] +[0-9.]+ PASS' "$work/all.log" || true)
echo "$passed of $runs passed; logs in $work"
[ "$passed" -eq "$runs" ]
