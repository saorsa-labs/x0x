"""The lab: well-behaved daemons, rogue daemons, and wire-level hostile peers.

Topology (one private plane, bootstrap only to each other):

- ``hub``   — one or more well-behaved Full nodes that form the backbone and
              are the only bootstrap seed every other node lists. With more
              than one hub they also seed each other.
- ``worker``— well-behaved Leaf nodes: the DM / group / KV participants whose
              correct operation the run grades.
- ``rogue`` — well-behaved daemons the harness drives into hostile use over
              their own REST API (stranger floods, removed-member chatter,
              file-offer floods, excessive publish rates).
- wire-hostile peers are the ``x0x-hostile-peer`` processes started by
  ``hostile.py``; the cluster records them for the isolation audit but does
  not own their lifecycle here.

Every address is checked against the lab policy before anything starts, and
the peer addresses the nodes report are audited while the run is live.
"""

from __future__ import annotations

import json
import random
import socket
import time
from pathlib import Path
from typing import Any

from .common import log
from .hosts import Host, LocalHost
from .isolation import IsolationError, LabPolicy
from .nodes import Daemon, peer_addresses


class Cluster:
    def __init__(self, *, run_dir: str, x0xd: str, network_id: str, policy: LabPolicy,
                 hosts: list[Host], log_level: str = "info",
                 n_hubs: int = 1, n_workers: int = 3, n_rogues: int = 1,
                 port_base: int = 0, rng: random.Random | None = None) -> None:
        self.run_dir = run_dir
        self.x0xd = x0xd
        self.network_id = network_id
        self.policy = policy
        self.hosts = hosts
        self.log_level = log_level
        self.rng = rng or random.Random(0xC0FFEE)
        self.hubs: list[Daemon] = []
        self.workers: list[Daemon] = []
        self.rogues: list[Daemon] = []
        self.wire_hostile: list[Any] = []
        self._build_plan(n_hubs, n_workers, n_rogues, port_base)

    # ── planning ──────────────────────────────────────────────────────────

    @property
    def all_daemons(self) -> list[Daemon]:
        return [*self.hubs, *self.workers, *self.rogues]

    @property
    def honest(self) -> list[Daemon]:
        """Nodes whose correct operation the run grades (hubs + workers)."""
        return [*self.hubs, *self.workers]

    def _host_for(self, index: int) -> Host:
        return self.hosts[index % len(self.hosts)]

    def _build_plan(self, n_hubs: int, n_workers: int, n_rogues: int, port_base: int) -> None:
        idx = 0
        local = all(h.is_local for h in self.hosts)
        ports = _PortAllocator(port_base, local=local)

        def mk(role: str, name: str, relay: bool, user_key: bool) -> Daemon:
            nonlocal idx
            host = self._host_for(idx)
            idx += 1
            api, quic = ports.next_pair(host)
            return Daemon(
                name=name, role=role, host=host, run_dir=self.run_dir, x0xd=self.x0xd,
                api_port=api, quic_port=quic, network_id=self.network_id,
                bootstrap=[], relay=relay, log_level=self.log_level, user_key=user_key,
            )

        for i in range(max(1, n_hubs)):
            self.hubs.append(mk("honest", f"hub{i+1}", relay=True, user_key=True))
        for i in range(n_workers):
            # Half the workers own a user key so same-owner and cert-verified
            # paths are exercised; the rest stay ownerless.
            self.workers.append(mk("honest", f"w{i+1}", relay=False, user_key=(i % 2 == 0)))
        for i in range(n_rogues):
            self.rogues.append(mk("rogue", f"rogue{i+1}", relay=False, user_key=(i % 2 == 0)))

        # Bootstrap wiring: hub1 seeds nobody; every other node seeds the hubs.
        hub_addrs = [h.quic_addr for h in self.hubs]
        for i, hub in enumerate(self.hubs):
            hub.bootstrap = [h.quic_addr for j, h in enumerate(self.hubs) if j != i]
        for node in [*self.workers, *self.rogues]:
            node.bootstrap = list(hub_addrs)

    # ── isolation audit ───────────────────────────────────────────────────

    def preflight_addresses(self) -> None:
        for node in self.all_daemons:
            self.policy.require(node.quic_addr, f"{node.name} bind")
            for peer in node.bootstrap:
                self.policy.require(peer, f"{node.name} bootstrap peer")

    def audit_live_peers(self) -> list[dict]:
        """Every peer address each node reports must be inside the lab."""
        findings = []
        for node in self.all_daemons:
            if not node.running():
                continue
            addrs = peer_addresses(node)
            bad = self.policy.violations(addrs)
            if bad:
                findings.append({"node": node.name, "offending_addresses": bad,
                                 "all_reported": addrs})
        return findings

    # ── lifecycle ─────────────────────────────────────────────────────────

    def start_all(self, stagger_s: float = 2.0, ready_timeout: float = 90.0) -> None:
        self.preflight_addresses()
        order = [*self.hubs, *self.workers, *self.rogues]
        for i, node in enumerate(order):
            node.prepare()
            node.start()
            log(f"started {node.name} ({node.role}) api={node.api_port} quic={node.quic_port} "
                f"on {node.host.name}")
            if i < len(order) - 1:
                time.sleep(stagger_s)
        for node in order:
            node.wait_ready(timeout=ready_timeout)
            log(f"ready {node.name} agent={(node.agent_id or '')[:16]} "
                f"user={'yes' if node.user_id else 'no'}")

    def stop_all(self, grace: float = 10.0) -> None:
        for node in reversed(self.all_daemons):
            try:
                node.stop(grace=grace)
            except Exception as exc:
                log(f"stop {node.name}: {exc!r}")

    def topology(self) -> dict:
        return {
            "network_id": self.network_id,
            "lab_networks": self.policy.describe(),
            "hosts": [{"name": h.name, "lab_ip": h.lab_ip, "local": h.is_local} for h in self.hosts],
            "nodes": [
                {
                    "name": n.name, "role": n.role, "host": n.host.name,
                    "relay": n.relay, "has_user_key": bool(n.user_id),
                    "agent_id": n.agent_id, "machine_id": n.machine_id, "user_id": n.user_id,
                    "api_port": n.api_port, "quic_port": n.quic_port,
                    "bootstrap": n.bootstrap,
                }
                for n in self.all_daemons
            ],
        }


class _PortAllocator:
    def __init__(self, base: int, local: bool) -> None:
        self.local = local
        self.cursor = base or 29800

    def next_pair(self, host: Host) -> tuple[int, int]:
        if self.local and host.is_local:
            return _free_port(), _free_port()
        api = self.cursor
        quic = self.cursor + 1
        self.cursor += 2
        return api, quic


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]
