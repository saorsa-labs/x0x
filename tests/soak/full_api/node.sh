#!/usr/bin/env bash
# usage: node.sh start|stop|restart <name> <api_port> <quic_port> [bootstrap_quic_port...]
set -u
ROOT="${SOAK_ROOT:-$HOME/soak-xx311}"
BIN="${SOAK_BIN:-$HOME/soak/src/target/soak-jemalloc/release}"
PLANE="${SOAK_PLANE:-x0x.soakxx311}"
cmd=$1; name=$2; api=$3; quic=$4; shift 4
case $name in soak-*) ;; *) echo "refusing $name: only instances named soak-* are managed here" >&2; exit 2 ;; esac
D="$ROOT/$name"
start() {
  mkdir -p "$D/data" "$D/home"
  bs=""
  for p in "$@"; do bs="$bs\"127.0.0.1:$p\", "; done
  cat > "$D/config.toml" <<TOML
instance_name = "$name"
network_id = "$PLANE"
data_dir = "$D/data"
api_address = "127.0.0.1:$api"
bind_address = "127.0.0.1:$quic"
mdns_enabled = false
port_mapping_enabled = false
bootstrap_peers = [${bs%, }]
log_level = "info"
TOML
  # The background group is redirected too: otherwise the subshell bash forks for `cd && ... &`
  # keeps the stdout pipe open and the caller (subprocess.run capture_output) waits for its timeout.
  { cd "$D" && X0X_HOME="$D/home" setsid nohup "$BIN/x0xd" --config "$D/config.toml" --name "$name" --no-hard-coded-bootstrap --no-port-mapping >> "$D/x0xd.log" 2>&1 < /dev/null & } > /dev/null 2>&1 < /dev/null
  sleep 2
  real=$(pgrep -f -- "x0xd --config $D/config.toml --name $name" | head -1)
  echo "${real:-$!}" > "$D/pid"
  for i in $(seq 1 60); do
    if curl -s -m 2 "http://127.0.0.1:$api/health" >/dev/null 2>&1; then echo "started $name pid=$(cat $D/pid) api=$api"; return 0; fi
    sleep 1
  done
  echo "FAILED to start $name"; tail -20 "$D/x0xd.log"; return 1
}
stop() {
  if [ -f "$D/pid" ]; then
    pid=$(cat "$D/pid")
    if ! { kill -0 "$pid" 2>/dev/null && tr '\0' ' ' < /proc/$pid/cmdline | grep -q -- "--name $name"; }; then
      pid=$(pgrep -f -- "x0xd --config $D/config.toml --name $name" | head -1)
    fi
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null && tr '\0' ' ' < /proc/$pid/cmdline | grep -q -- "--name $name"; then
      kill -TERM "$pid"; for i in $(seq 1 30); do kill -0 "$pid" 2>/dev/null || break; sleep 0.5; done
      kill -0 "$pid" 2>/dev/null && kill -KILL "$pid"
      echo "stopped $name pid=$pid"
    else
      echo "$name not running"
    fi
  fi
}
case $cmd in
  start) start "$@" ;;
  stop) stop ;;
  restart) stop; sleep 1; start "$@" ;;
  shutdown) curl -s -X POST -H "Authorization: Bearer $(cat $D/data/api-token)" "http://127.0.0.1:$api/shutdown"; echo ;;
esac
