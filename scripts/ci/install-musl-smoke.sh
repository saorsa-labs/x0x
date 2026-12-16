#!/bin/sh
# Install + musl smoke (#2639). Runs inside a clean container (debian:12,
# ubuntu:22.04, alpine) as the repo's CI job, or locally with SMOKE_BIN_DIR.
#
#   1. Unless SMOKE_BIN_DIR is set: stamp scripts/install.sh with the signed
#      release tag (SMOKE_TAG) and run it with --no-start. On hosts below
#      glibc 2.39 and on Alpine this must select the static musl build and
#      verify its ML-DSA-65 manifest signature with that very binary.
#   2. Start two named x0xd instances on loopback only. Each has its own
#      config and data dir, its own ports, a private plane id, no mDNS, no UPnP
#      and bootstrap_peers pointing only at the other instance, so nothing
#      talks to the production mesh.
#   3. Run 'x0x setup --yes' on each, trust each side, and exchange direct
#      messages in both directions, checking the receiver's /direct/events.
set -eu

SMOKE_TAG="${SMOKE_TAG:-v0.64.0}"
REPO_DIR="${REPO_DIR:-$(cd "$(dirname "$0")/../.." && pwd)}"
HOME="${HOME:-/root}"; export HOME
WORK="${SMOKE_WORK:-$(mktemp -d)}"
mkdir -p "$WORK"
PORT_A=19881; PORT_B=19882; API_A=19891; API_B=19892
PLANE="x0x.install-smoke"
A=smoke-a; B=smoke-b

CONFIG_ROOT="${XDG_CONFIG_HOME:-$HOME/.config}"
DATA_ROOT="${XDG_DATA_HOME:-$HOME/.local/share}"
case "$(uname -s)" in Darwin) CONFIG_ROOT="$HOME/Library/Application Support"; DATA_ROOT="$HOME/Library/Application Support" ;; esac
X0X=x0x

dump_logs() {
    for n in "$A" "$B"; do
        for f in "$DATA_ROOT/x0x-$n/logs/x0xd.log" "$DATA_ROOT/x0x-$n/x0xd.log"; do
            if [ -f "$f" ]; then echo "--- tail $f" >&2; tail -n 40 "$f" >&2; fi
        done
    done
    return 0
}
fail() { echo "SMOKE FAIL: $*" >&2; dump_logs; exit 1; }
cleanup() {
    for n in "$A" "$B"; do "$X0X" --name "$n" stop >/dev/null 2>&1 || true; done
    for p in $(pgrep -f 'x0xd --name smoke-' 2>/dev/null || true); do kill "$p" 2>/dev/null || true; done
    return 0
}

if [ -f /etc/alpine-release ]; then
    apk add --no-cache curl ca-certificates >/dev/null
elif command -v apt-get >/dev/null 2>&1; then
    apt-get update -qq >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl ca-certificates procps >/dev/null
fi
command -v curl >/dev/null 2>&1 || fail "curl is required"

HOST_NAME=$(uname -sr)
if [ -r /etc/os-release ]; then HOST_NAME=$(sed -n 's/^PRETTY_NAME="\(.*\)"$/\1/p' /etc/os-release); fi
echo "== host: $HOST_NAME, arch $(uname -m)"
echo "== libc: $(getconf GNU_LIBC_VERSION 2>/dev/null || ldd --version 2>&1 | head -n 1 || true)"

if [ -n "${SMOKE_BIN_DIR:-}" ]; then
    BIN_DIR="$SMOKE_BIN_DIR"
else
    # Single line, only [v0-9.] (a newline is outside that set, and grep -x
    # alone would accept any one matching line), then the exact shape.
    case "$SMOKE_TAG" in
        ""|*[!v0-9.]*) fail "SMOKE_TAG must be a single-line stable vX.Y.Z tag" ;;
    esac
    if ! printf '%s\n' "$SMOKE_TAG" | grep -Eqx 'v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)'; then
        fail "SMOKE_TAG must be a stable vX.Y.Z tag"
    fi
    sed "s/@X0X_INSTALL_TAG@/$SMOKE_TAG/" "$REPO_DIR/scripts/install.sh" > "$WORK/install.sh"
    grep -qF "PINNED_TAG=\"$SMOKE_TAG\"" "$WORK/install.sh" || fail "could not stamp the installer with $SMOKE_TAG"
    echo "== install.sh --no-start (pinned $SMOKE_TAG)"
    sh "$WORK/install.sh" --no-start > "$WORK/install.out" 2>&1 || { cat "$WORK/install.out" >&2; fail "install.sh failed"; }
    cat "$WORK/install.out"
    if [ "${EXPECT_MUSL:-1}" = 1 ]; then
        grep -q 'static linux-x64-musl build' "$WORK/install.out" || fail "installer did not pick the musl build on this host"
    fi
    BIN_DIR="$HOME/.local/bin"
fi
X0X="$BIN_DIR/x0x"; X0XD="$BIN_DIR/x0xd"
if [ ! -x "$X0X" ] || [ ! -x "$X0XD" ]; then fail "x0x/x0xd not installed in $BIN_DIR"; fi
PATH="$BIN_DIR:$PATH"; export PATH
echo "== $("$X0X" --version) / $("$X0XD" --version)"
trap 'cleanup' EXIT

write_config() { # name bind api peer
    mkdir -p "$CONFIG_ROOT/x0x-$1"
    cat > "$CONFIG_ROOT/x0x-$1/config.toml" <<TOML
network_id = "$PLANE"
bind_address = "127.0.0.1:$2"
api_address = "127.0.0.1:$3"
bootstrap_peers = ["127.0.0.1:$4"]
mdns_enabled = false
port_mapping_enabled = false
log_level = "info"

# No GitHub release polling and no self-upgrade while the test runs.
[update]
enabled = false
TOML
}
write_config "$A" "$PORT_A" "$API_A" "$PORT_B"
write_config "$B" "$PORT_B" "$API_B" "$PORT_A"

echo "== x0x setup --yes (starts each daemon on its loopback-only config)"
for n in "$A" "$B"; do
    "$X0X" --name "$n" setup --yes > "$WORK/setup-$n.out" 2>&1 || { cat "$WORK/setup-$n.out" >&2; fail "x0x setup --yes failed for $n"; }
    tail -n 5 "$WORK/setup-$n.out"
done

api_get()  { curl -sf -H "Authorization: Bearer $2" "http://127.0.0.1:$1$3"; }
api_post() { curl -sf -X POST -H "Authorization: Bearer $2" -H 'Content-Type: application/json' -d "$4" "http://127.0.0.1:$1$3"; }
TOKEN_A=$(cat "$DATA_ROOT/x0x-$A/api-token"); TOKEN_B=$(cat "$DATA_ROOT/x0x-$B/api-token")
field() { sed -n "s/.*\"$1\":\"\([^\"]*\)\".*/\1/p" | head -n 1; }

ID_A=$(api_get "$API_A" "$TOKEN_A" /agent | field agent_id)
ID_B=$(api_get "$API_B" "$TOKEN_B" /agent | field agent_id)
if [ "${#ID_A}" -ne 64 ] || [ "${#ID_B}" -ne 64 ] || [ "$ID_A" = "$ID_B" ]; then fail "could not read two distinct agent ids"; fi
echo "== agents: A=$(echo "$ID_A" | cut -c1-12) B=$(echo "$ID_B" | cut -c1-12)"

echo "== trust each side, connect"
"$X0X" --name "$B" trust set "$ID_A" trusted >/dev/null || fail "trust set on B failed"
"$X0X" --name "$A" trust set "$ID_B" trusted >/dev/null || fail "trust set on A failed"

i=0; R=""
while [ $i -lt 40 ]; do
    R=$(api_post "$API_A" "$TOKEN_A" /agents/connect "{\"agent_id\":\"$ID_B\"}" 2>/dev/null || true)
    case "$R" in *Direct*|*Coordinated*|*Already*|*direct*|*already*) break ;; esac
    i=$((i + 1)); sleep 1
done
if [ $i -ge 40 ]; then fail "A never connected to B over loopback (last: $R)"; fi

b64() { printf '%s' "$1" | base64 | tr -d '\n'; }
send_and_expect() { # from_api from_token to_id to_api to_token label
    MSG="smoke-$6-$(date +%s)"; PAY=$(b64 "$MSG")
    EVT="$WORK/events-$6.log"; : > "$EVT"
    curl -NsS -m 12 -H "Authorization: Bearer $5" "http://127.0.0.1:$4/direct/events" > "$EVT" 2>/dev/null &
    LPID=$!
    sleep 1
    S=$(api_post "$1" "$2" /direct/send "{\"agent_id\":\"$3\",\"payload\":\"$PAY\"}" 2>&1) || { kill "$LPID" 2>/dev/null || true; fail "$6: send failed: $S"; }
    n=0
    while [ $n -lt 10 ]; do
        if grep -q "$PAY" "$EVT"; then break; fi
        n=$((n + 1)); sleep 1
    done
    kill "$LPID" 2>/dev/null || true; wait "$LPID" 2>/dev/null || true
    if ! grep -q "$PAY" "$EVT"; then fail "$6: receiver did not get the message (send said: $S)"; fi
    echo "   PASS $6"
}
echo "== direct messages"
send_and_expect "$API_A" "$TOKEN_A" "$ID_B" "$API_B" "$TOKEN_B" a-to-b
send_and_expect "$API_B" "$TOKEN_B" "$ID_A" "$API_A" "$TOKEN_A" b-to-a
# A short burst each way puts the allocator (jemalloc on musl, #1172) under some load.
for k in 1 2 3 4 5 6 7 8; do
    send_and_expect "$API_A" "$TOKEN_A" "$ID_B" "$API_B" "$TOKEN_B" "burst-a-$k"
    send_and_expect "$API_B" "$TOKEN_B" "$ID_A" "$API_A" "$TOKEN_A" "burst-b-$k"
done > "$WORK/burst.out"
echo "   PASS 16-message burst"

# Isolation guard: each daemon may know only the other one.
for p in "$API_A:$TOKEN_A" "$API_B:$TOKEN_B"; do
    H=$(api_get "${p%%:*}" "${p#*:}" /health)
    PEERS=$(printf '%s' "$H" | sed -n 's/.*"peers":\([0-9][0-9]*\).*/\1/p')
    echo "   health peers=$PEERS"
    if [ -z "$PEERS" ] || [ "$PEERS" -ne 1 ]; then fail "unexpected peer count '$PEERS' (exactly the other loopback daemon is expected): $H"; fi
done

for n in "$A" "$B"; do
    if ! pgrep -f "x0xd --name $n" >/dev/null 2>&1; then fail "daemon $n is no longer running"; fi
done
echo "SMOKE PASS: install ($SMOKE_TAG), setup --yes, two loopback daemons, DMs both ways"
