"""Drive the wire-level ``x0x-hostile-peer`` processes alongside the run.

Each wire peer is the Rust binary pointed at one of the lab's hub backbone
nodes. A peer cycles through the wire fault modes for the life of the run
(one binary invocation per mode, with a per-mode budget), so malformed and
oversized frames, stalled streams, plane-hello abuse, and identity /
connection churn all land on the backbone while the honest workload runs.

The peers run through the same ``Host`` abstraction as the daemons, so a
multi-machine lab starts them on whichever host owns the hub they target.
Their JSON action lines are tee'd into the run directory and summarised for
the report.
"""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Any

from .common import log, now_ms

WIRE_MODES = [
    "malformed_frames",
    "oversized_frames",
    "stalled_streams",
    "plane_mismatch",
    "id_churn",
    "connect_flood",
]


class WirePeer(threading.Thread):
    def __init__(self, *, index: int, binary_remote: str, hub, out_dir: Path,
                 network_id: str, stop: threading.Event, mode_budget_s: float = 45.0) -> None:
        super().__init__(daemon=True, name=f"wire{index}")
        self.index = index
        self.binary = binary_remote
        self.hub = hub
        self.host = hub.host
        self.out_dir = out_dir
        self.network_id = network_id
        self.stop = stop
        self.mode_budget_s = mode_budget_s
        self.label = f"wire{index}"
        self.log_path = f"{out_dir}/wire-{self.label}.log"
        self.actions: list[dict] = []
        self.lock = threading.Lock()
        self._cur = None

    def run(self) -> None:
        # Offset the starting mode per peer so they overlap different faults.
        i = self.index
        while not self.stop.is_set():
            mode = WIRE_MODES[i % len(WIRE_MODES)]
            i += 1
            self._run_mode(mode)
            self.stop.wait(1.0)

    def _run_mode(self, mode: str) -> None:
        argv = [
            self.binary,
            "--bootstrap", self.hub.quic_addr,
            "--plane", self.network_id,
            "--mode", mode,
            "--duration", str(self.mode_budget_s),
            "--bind", f"{self.host.lab_ip}:0",
            "--label", self.label,
        ]
        log(f"wire{self.index}: {mode} -> {self.hub.name} ({self.hub.quic_addr})")
        try:
            proc = self.host.spawn(argv, self.log_path, {}, str(self.out_dir), f"{self.label}:{mode}")
        except Exception as exc:
            log(f"wire{self.index}: spawn {mode} failed: {exc!r}")
            return
        self._cur = proc
        deadline = time.monotonic() + self.mode_budget_s + 30
        while time.monotonic() < deadline:
            if not proc.alive():
                break
            if self.stop.is_set():
                proc.stop(grace=5)
                break
            time.sleep(1.0)
        if proc.alive():
            proc.stop(grace=5)
        self._collect()

    def _collect(self) -> None:
        text = self.host.tail(self.log_path, 200_000)
        for line in text.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                obj = json.loads(line)
            except ValueError:
                continue
            if obj.get("action") in ("malformed_frames", "oversized_frames", "stalled_streams",
                                     "plane_mismatch", "id_churn", "connect_flood", "error"):
                with self.lock:
                    # de-dupe by (action, a counter field) so re-reads of the
                    # growing log don't double-count.
                    key = (obj.get("action"), obj.get("sent"), obj.get("opened"),
                           obj.get("cycles"), obj.get("connections"), obj.get("hellos_sent"))
                    if not any(self._key(a) == key for a in self.actions[-12:]):
                        self.actions.append(obj)

    @staticmethod
    def _key(a: dict):
        return (a.get("action"), a.get("sent"), a.get("opened"),
                a.get("cycles"), a.get("connections"), a.get("hellos_sent"))

    def stop_now(self) -> None:
        if self._cur is not None and self._cur.alive():
            self._cur.stop(grace=5)

    def summary(self) -> dict:
        with self.lock:
            acts = list(self.actions)
        totals: dict[str, dict] = {}
        for a in acts:
            m = a.get("action")
            d = totals.setdefault(m, {})
            for k in ("sent", "errors", "opened", "cycles", "connect_errors",
                      "connections", "hellos_sent"):
                if isinstance(a.get(k), (int, float)):
                    d[k] = d.get(k, 0) + a[k]
        return {"label": self.label, "hub": self.hub.name, "totals": totals,
                "errors": [a for a in acts if a.get("action") == "error"][:10]}


def start_wire_hostile_peers(binary_local: str, cluster, n: int, out_dir: Path,
                             stop: threading.Event):
    """Stage the binary onto each host that will run a peer, then start n peers."""
    out_dir = Path(out_dir)
    hubs = cluster.hubs or cluster.honest
    peers = []
    staged: dict[int, str] = {}
    for i in range(n):
        hub = hubs[i % len(hubs)]
        host = hub.host
        remote = staged.get(id(host))
        if remote is None:
            if host.is_local:
                remote = str(Path(binary_local).resolve())
            else:
                remote = f"{cluster.run_dir}/x0x-hostile-peer"
                host.mkdirs(cluster.run_dir)
                host.put(Path(binary_local), remote)
            staged[id(host)] = remote
        peer = WirePeer(index=i, binary_remote=remote, hub=hub, out_dir=out_dir,
                        network_id=cluster.network_id, stop=stop)
        peer.start()
        peers.append(peer)
    return peers
