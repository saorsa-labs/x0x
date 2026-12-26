"""One ``x0xd`` daemon of the lab: config, lifecycle, REST and DM event stream.

The same class runs a well-behaved node and a *rogue* node: a real, correct
daemon that the harness drives into hostile use through its own REST API
(a stranger that floods DMs and file offers, a member that keeps talking
after it was removed). Hostile peers that break the wire protocol itself are
the ``x0x-hostile-peer`` processes in ``hostile.py``.
"""

from __future__ import annotations

import base64
import http.client
import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

from .common import dig, log
from .hosts import Host, Proc

READY_TIMEOUT_S = 90.0


class ApiError(RuntimeError):
    pass


def http_json(base: str, path: str, method: str = "GET", body: Any = None,
              token: str | None = None, timeout: float = 15.0) -> dict:
    """``{"status": int, "body": parsed-or-text}``. ``OSError`` when unreachable."""
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(base + path, data=data, headers=headers, method=method)
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            raw = resp.read()
            status = resp.status
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        status = exc.code
    try:
        parsed = json.loads(raw) if raw else None
    except ValueError:
        parsed = raw.decode(errors="replace")
    return {"status": status, "body": parsed}


# Never route lab REST calls through an environment proxy.
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def b64(text: str | bytes) -> str:
    raw = text.encode() if isinstance(text, str) else text
    return base64.b64encode(raw).decode()


def unb64(text: str) -> bytes:
    try:
        return base64.b64decode(text, validate=False)
    except (ValueError, TypeError):
        return b""


class Daemon:
    """An ``x0xd`` process started by the harness."""

    def __init__(self, *, name: str, role: str, host: Host, run_dir: str, x0xd: str,
                 api_port: int, quic_port: int, network_id: str, bootstrap: list[str],
                 relay: bool, log_level: str, user_key: bool = False,
                 extra_toml: str = "") -> None:
        self.name = name
        self.role = role  # "honest" | "rogue"
        self.host = host
        self.x0xd = x0xd
        self.api_port = api_port
        self.quic_port = quic_port
        self.network_id = network_id
        self.bootstrap = list(bootstrap)
        self.relay = relay
        self.log_level = log_level
        self.user_key = user_key
        self.extra_toml = extra_toml
        self.dir = f"{run_dir}/nodes/{name}"
        self.data_dir = f"{self.dir}/data"
        self.identity_dir = f"{self.dir}/identity"
        self.home_dir = f"{self.dir}/home"
        self.config_path = f"{self.dir}/config.toml"
        self.log_path = f"{self.dir}/daemon.log"
        self.proc: Proc | None = None
        self.token: str | None = None
        self.agent_id: str | None = None
        self.machine_id: str | None = None
        self.user_id: str | None = None
        self.base = ""
        self.starts = 0
        self.expected_stops = 0
        self.unexpected_exits: list[dict] = []
        self._events: "EventStream | None" = None

    # ── config ────────────────────────────────────────────────────────────

    @property
    def quic_addr(self) -> str:
        ip = self.host.lab_ip
        return f"[{ip}]:{self.quic_port}" if ":" in ip else f"{ip}:{self.quic_port}"

    def render_config(self) -> str:
        peers = ", ".join(json.dumps(p) for p in self.bootstrap)
        lines = [
            f"instance_name = {json.dumps('hs-' + self.name)}",
            f"network_id = {json.dumps(self.network_id)}",
            f"data_dir = {json.dumps(self.data_dir)}",
            f"identity_dir = {json.dumps(self.identity_dir)}",
            f"bind_address = {json.dumps(self.quic_addr)}",
            f"api_address = {json.dumps('127.0.0.1:' + str(self.api_port))}",
            "mdns_enabled = false",
            "port_mapping_enabled = false",
            f"bootstrap_peers = [{peers}]",
            f"log_level = {json.dumps(self.log_level)}",
        ]
        if self.user_key:
            lines.append(f"user_key_path = {json.dumps(self.identity_dir + '/user.key')}")
        lines += ["", "[update]", "enabled = false", "", "[network]", "nat64_synthesis = false"]
        if self.relay:
            lines += ["", "[gossip]", "relay = true"]
        if self.extra_toml:
            lines += ["", self.extra_toml.strip()]
        return "\n".join(lines) + "\n"

    def argv(self) -> list[str]:
        return [
            self.x0xd,
            "--config", self.config_path,
            "--no-hard-coded-bootstrap",
            "--skip-update-check",
            "--no-port-mapping",
            "--disable-peer-cache",
        ]

    def env(self) -> dict[str, str]:
        # Nothing of the operator's own x0x state is reachable: HOME and the
        # XDG roots point inside the run directory.
        return {
            "HOME": self.home_dir,
            "X0X_HOME": self.home_dir,
            "XDG_CONFIG_HOME": f"{self.home_dir}/.config",
            "XDG_DATA_HOME": f"{self.home_dir}/.local/share",
            "XDG_CACHE_HOME": f"{self.home_dir}/.cache",
            "NO_PROXY": "127.0.0.1,localhost,::1",
            "no_proxy": "127.0.0.1,localhost,::1",
            "RUST_BACKTRACE": "1",
        }

    def prepare(self) -> None:
        for d in (self.dir, self.data_dir, self.identity_dir, self.home_dir):
            self.host.mkdirs(d)
        self.host.write_text(self.config_path, self.render_config())

    # ── lifecycle ─────────────────────────────────────────────────────────

    def start(self) -> None:
        self.proc = self.host.spawn(self.argv(), self.log_path, self.env(), self.dir, self.name)
        self.starts += 1
        self.base = self.host.api_base(self.api_port)

    def wait_ready(self, timeout: float = READY_TIMEOUT_S) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.proc is None or not self.proc.alive():
                raise ApiError(f"{self.name}: x0xd exited during startup (see {self.log_path})")
            try:
                if http_json(self.base, "/health", timeout=3)["status"] == 200:
                    break
            except OSError:
                pass
            time.sleep(0.5)
        else:
            raise ApiError(f"{self.name}: /health not up in {timeout:.0f}s")
        while time.monotonic() < deadline:
            token = self.host.read_text(f"{self.data_dir}/api-token")
            if token and token.strip():
                self.token = token.strip()
                break
            time.sleep(0.3)
        else:
            raise ApiError(f"{self.name}: api-token not written in {timeout:.0f}s")
        body = self.get("/agent")["body"] or {}
        self.agent_id = body.get("agent_id") or self.agent_id
        self.machine_id = body.get("machine_id") or self.machine_id
        self.user_id = body.get("user_id") or self.user_id
        if not self.agent_id:
            raise ApiError(f"{self.name}: GET /agent returned no agent_id: {body}")

    def running(self) -> bool:
        return self.proc is not None and self.proc.alive()

    def stop(self, grace: float = 10.0) -> str:
        if self.proc is None:
            return "not-started"
        self.expected_stops += 1
        how = self.proc.stop(grace)
        return how

    def kill9(self) -> None:
        if self.proc is not None and self.proc.alive():
            self.expected_stops += 1
            self.proc.signal(9)
            self.proc.wait(5.0)

    def note_if_exited(self) -> bool:
        """Record an exit the harness did not ask for. True when one is found."""
        if self.proc is None or self.proc.alive():
            return False
        if self.expected_stops >= self.starts:
            return False
        self.unexpected_exits.append({
            "t": time.time(),
            "exit_code": self.proc.exit_code,
            "log_tail": self.host.tail(self.log_path, 4000),
        })
        self.expected_stops = self.starts  # count each exit once
        return True

    # ── REST ──────────────────────────────────────────────────────────────

    def req(self, method: str, path: str, body: Any = None, timeout: float = 15.0,
            auth: bool = True) -> dict:
        return http_json(self.base, path, method=method, body=body,
                         token=self.token if auth else None, timeout=timeout)

    def get(self, path: str, timeout: float = 15.0) -> dict:
        return self.req("GET", path, timeout=timeout)

    def post(self, path: str, body: Any = None, timeout: float = 15.0) -> dict:
        return self.req("POST", path, body=body, timeout=timeout)

    def try_get(self, path: str, timeout: float = 10.0) -> Any:
        """Body of a 200 GET, or ``None`` (unreachable, non-200)."""
        try:
            r = self.get(path, timeout=timeout)
        except OSError:
            return None
        return r["body"] if r["status"] == 200 else None

    # ── DM event stream ───────────────────────────────────────────────────

    def start_events(self, on_dm: Callable[["Daemon", dict, float], None]) -> None:
        self._events = EventStream(self, on_dm)
        self._events.start()

    def stop_events(self) -> None:
        if self._events is not None:
            self._events.stop()

    def events_connected(self) -> bool:
        return self._events is not None and self._events.connected.is_set()


class EventStream(threading.Thread):
    """Reads ``GET /direct/events`` (SSE) and reconnects for the life of the run.

    The stream is the live view an agent sees. ``/history`` stays the durable
    record the workload reconciles against, because a stream that reconnects
    can miss frames by design.
    """

    def __init__(self, node: Daemon, on_dm: Callable[[Daemon, dict, float], None]) -> None:
        super().__init__(daemon=True, name=f"sse-{node.name}")
        self.node = node
        self.on_dm = on_dm
        self.stop_flag = threading.Event()
        self.connected = threading.Event()
        self.reconnects = 0

    def stop(self) -> None:
        self.stop_flag.set()

    def run(self) -> None:
        while not self.stop_flag.is_set():
            self.connected.clear()
            if not self.node.running() or not self.node.token:
                time.sleep(1.0)
                continue
            try:
                self._read_once()
            except (OSError, http.client.HTTPException, ValueError):
                pass
            self.reconnects += 1
            self.stop_flag.wait(1.0)

    def _read_once(self) -> None:
        url = urllib.parse.urlparse(self.node.base)
        conn = http.client.HTTPConnection(url.hostname, url.port, timeout=45)
        try:
            conn.request("GET", "/direct/events", headers={
                "Authorization": "Bearer " + (self.node.token or ""),
                "Accept": "text/event-stream",
            })
            resp = conn.getresponse()
            if resp.status != 200:
                return
            self.connected.set()
            event = "message"
            data_lines: list[str] = []
            while not self.stop_flag.is_set():
                raw = resp.readline()
                if not raw:
                    return
                line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                if line.startswith(":"):
                    continue  # keepalive comment
                if line == "":
                    if data_lines:
                        self._dispatch(event, "\n".join(data_lines))
                    event, data_lines = "message", []
                    continue
                field, _, value = line.partition(":")
                value = value[1:] if value.startswith(" ") else value
                if field == "event":
                    event = value
                elif field == "data":
                    data_lines.append(value)
        finally:
            conn.close()

    def _dispatch(self, event: str, data: str) -> None:
        if event not in ("direct_message", "message"):
            return
        try:
            frame = json.loads(data)
        except ValueError:
            return
        if isinstance(frame, dict) and "sender" in frame and "payload" in frame:
            try:
                self.on_dm(self.node, frame, time.time())
            except Exception as exc:  # a callback bug must not kill the reader
                log(f"event callback error on {self.node.name}: {exc!r}")


def peer_addresses(node: Daemon) -> list[str]:
    """Every transport address this node reports for a peer, for the isolation audit."""
    addrs: list[str] = []
    for path in ("/peers", "/diagnostics/connectivity", "/network/bootstrap-cache"):
        body = node.try_get(path)
        if body is None:
            continue
        _collect_addrs(body, addrs)
    return sorted(set(addrs))


_ADDR_KEYS = ("addr", "address", "addresses", "remote_addr", "remote_address", "socket_addr",
              "external_addrs", "observed_addr", "peer_addr", "endpoint", "endpoints")


def _collect_addrs(obj: Any, out: list[str], key: str = "") -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            _collect_addrs(v, out, k)
    elif isinstance(obj, list):
        for v in obj:
            _collect_addrs(v, out, key)
    elif isinstance(obj, str) and key in _ADDR_KEYS and _looks_like_sockaddr(obj):
        out.append(obj)


def _looks_like_sockaddr(text: str) -> bool:
    if not text or len(text) > 64 or " " in text:
        return False
    head = text[1:text.find("]")] if text.startswith("[") else text.rsplit(":", 1)[0]
    return bool(head) and all(c in "0123456789abcdefABCDEF.:" for c in head)
