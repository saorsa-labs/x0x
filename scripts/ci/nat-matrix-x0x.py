#!/usr/bin/env python3
"""Automated Linux netns + nftables + tc netem daemon NAT-matrix suite for x0xd.

Drives real `x0xd` binaries with Phase 3 default-on traversal config across
isolated kernel network namespaces, verifying:
  - x1: Cone <-> Cone gossip discovery, /diagnostics/connectivity migration schema, direct DMs
  - x2: PublicAutoPromoteTracker community MASQUE relay auto-promotion + Hard <-> Hard 1,280 B MTU
  - x3: Live MASQUE Hybrid Relay -> Direct (0x50C6) -> Direct Blackhole Standby Failover (0x50C7)
  - x4: IPv4-Only <-> IPv6-Only dual-stack MASQUE relay bridging via x0xd
"""

from __future__ import annotations

import argparse
import atexit
import base64
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import textwrap
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class InfraError(RuntimeError):
    """Kernel / netns / nftables conformance failure (not a product bug)."""


class AssertionFailure(RuntimeError):
    """x0xd product invariant failure."""


def run_cmd(
    cmd: list[str],
    *,
    input_text: str | None = None,
    check: bool = True,
    timeout: float = 30.0,
) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        cmd,
        input=input_text,
        text=True,
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    if check and proc.returncode != 0:
        raise InfraError(
            f"command failed ({proc.returncode}): {' '.join(cmd)}\n"
            f"stdout: {proc.stdout.strip()}\nstderr: {proc.stderr.strip()}"
        )
    return proc


def sudo_cmd(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
    if os.geteuid() != 0:
        cmd = ["sudo", "-n"] + cmd
    return run_cmd(cmd, **kwargs)


def netns_exec(ns: str, cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
    return sudo_cmd(["ip", "netns", "exec", ns] + cmd, **kwargs)


def parse_nft_counter(nft_output: str, token: str) -> tuple[int, int]:
    total_pkts = 0
    total_bytes = 0
    pattern = re.compile(r"counter packets (\d+) bytes (\d+)")
    for line in nft_output.splitlines():
        if token in line:
            match = pattern.search(line)
            if match:
                total_pkts += int(match.group(1))
                total_bytes += int(match.group(2))
    return total_pkts, total_bytes


def render_x0xd_config(
    *,
    data_dir: Path,
    identity_dir: Path,
    bind_address: str,
    network_id: str,
    bootstrap_peers: list[str],
    relay_service_enabled: bool | None = None,
    api_address: str = "127.0.0.1:12700",
) -> str:
    """Render an isolated x0xd TOML config exercising Phase 3 default-on traversal."""
    peers_toml = ", ".join(json.dumps(p) for p in bootstrap_peers)
    lines = [
        f"data_dir = {json.dumps(str(data_dir))}",
        f"identity_dir = {json.dumps(str(identity_dir))}",
        f"bind_address = {json.dumps(bind_address)}",
        f"api_address = {json.dumps(api_address)}",
        f"bootstrap_peers = [{peers_toml}]",
        f"network_id = {json.dumps(network_id)}",
        "mdns_enabled = false",
    ]
    if relay_service_enabled is not None:
        lines.append(f"relay_service_enabled = {'true' if relay_service_enabled else 'false'}")
    lines.extend(
        [
            "[history]",
            "enabled = false",
            "[update]",
            "enabled = false",
        ]
    )
    return "\n".join(lines) + "\n"


def assert_dm_raw_quic(resp: dict[str, Any], label: str) -> None:
    """Require a DM response to succeed specifically over raw QUIC (never gossip_inbox fallback)."""
    if not resp.get("ok") or resp.get("path") != "raw_quic_acked":
        raise AssertionFailure(f"{label} did not succeed over raw_quic_acked: {resp}")


def assert_connect_ok(resp: dict[str, Any], label: str) -> None:
    """Verify POST /agents/connect succeeded and did not return an unreachable outcome."""
    outcome = str(resp.get("outcome", "")).lower()
    if not resp.get("ok") or outcome in ("unreachable", "not_found", "notfound"):
        raise AssertionFailure(f"{label} /agents/connect failed: {resp}")


def assert_peer_mtu_healthy(
    diag: dict[str, Any], peer_machine_id: str, max_mtu: int, label: str
) -> dict[str, Any]:
    """Verify per_peer_transport has stats for peer_machine_id with MTU <= max_mtu and 0 black holes."""
    row = next(
        (p for p in diag.get("per_peer_transport", []) if p.get("peer_id") == peer_machine_id),
        None,
    )
    if not row or not row.get("connected"):
        raise AssertionFailure(f"{label}: missing connected per_peer_transport row for {peer_machine_id}: {diag}")
    mtu = row.get("current_mtu")
    black_holes = row.get("black_holes_detected")
    if mtu is None or int(mtu) <= 0 or int(mtu) > max_mtu:
        raise AssertionFailure(f"{label}: invalid current_mtu={mtu} (expected 1..={max_mtu}): {row}")
    if black_holes is None or int(black_holes) != 0:
        raise AssertionFailure(f"{label}: MTU black hole detected (black_holes_detected={black_holes}): {row}")
    return row


def assert_generation_preserved(
    gen_before: int | None, gen_after: int | None, label: str
) -> None:
    """Assert both generations are non-None integers and identical (in-place migration/failover)."""
    if gen_before is None or gen_after is None or gen_before != gen_after:
        raise AssertionFailure(
            f"{label}: connection generation not preserved (before={gen_before}, after={gen_after})"
        )


def wait_until(predicate: Any, timeout_s: float, interval_s: float = 0.5, desc: str = "condition") -> Any:
    deadline = time.monotonic() + timeout_s
    last = None
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        try:
            last = predicate()
            last_err = None
            if last:
                return last
        except InfraError as exc:
            last_err = exc
        time.sleep(interval_s)
    extra = f", last_err={last_err}" if last_err is not None else ""
    raise AssertionFailure(f"timed out after {timeout_s}s waiting for {desc} (last={last}{extra})")


class X0xdHandle:
    """Controls a single `x0xd` process inside a Linux netns via its loopback REST API."""

    def __init__(
        self,
        name: str,
        ns: str,
        binary: Path,
        config_text: str,
        work_dir: Path,
        log_path: Path,
    ) -> None:
        self.name = name
        self.ns = ns
        self.work_dir = work_dir
        self.data_dir = work_dir / "data"
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.identity_dir = work_dir / "identity"
        self.identity_dir.mkdir(parents=True, exist_ok=True)
        self.config_path = work_dir / "config.toml"
        self.config_path.write_text(config_text, encoding="utf-8")
        self.log_path = log_path
        self._log_fp = open(log_path, "w", encoding="utf-8")

        env = os.environ.copy()
        env["HOME"] = str(work_dir)
        env["XDG_DATA_HOME"] = str(work_dir / "xdg-data")
        env["XDG_CONFIG_HOME"] = str(work_dir / "xdg-config")
        env["RUST_LOG"] = env.get(
            "X0X_NAT_MATRIX_LOG",
            "info,ant_quic::masque=debug,ant_quic::p2p_endpoint::relay_punch=debug,ant_quic::relay_punch=debug",
        )
        prefix = ["sudo", "-n", "-E"] if os.geteuid() != 0 else []
        cmd = prefix + [
            "ip",
            "netns",
            "exec",
            ns,
            str(binary),
            "--config",
            str(self.config_path),
            "--no-hard-coded-bootstrap",
            "--skip-update-check",
            "--no-port-mapping",
        ]
        self.proc = subprocess.Popen(
            cmd,
            stdout=self._log_fp,
            stderr=subprocess.STDOUT,
            env=env,
        )
        self.token = ""
        self.agent_id = ""
        self.machine_id = ""

    def wait_ready(self, timeout_s: float = 25.0) -> None:
        self._wait_health(timeout_s=timeout_s)
        token_path = self.data_dir / "api-token"
        self.token = token_path.read_text(encoding="utf-8").strip()
        agent = self.api_get("/agent")
        self.agent_id = agent["agent_id"]
        self.machine_id = agent["machine_id"]

    def _wait_health(self, timeout_s: float = 25.0) -> None:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise InfraError(
                    f"x0xd {self.name} exited early (rc={self.proc.returncode}); see {self.log_path}"
                )
            res = netns_exec(
                self.ns,
                ["curl", "-sf", "--max-time", "2", "http://127.0.0.1:12700/health"],
                check=False,
            )
            if res.returncode == 0:
                return
            time.sleep(0.3)
        raise InfraError(f"x0xd {self.name} failed health check within {timeout_s}s; see {self.log_path}")

    def api_get(self, path: str, timeout: float = 10.0) -> dict[str, Any]:
        res = netns_exec(
            self.ns,
            [
                "curl",
                "-sfS",
                "--max-time",
                str(int(timeout)),
                "-H",
                f"Authorization: Bearer {self.token}",
                f"http://127.0.0.1:12700{path}",
            ],
            timeout=timeout + 5.0,
        )
        return json.loads(res.stdout)

    def api_post(self, path: str, body: dict[str, Any], timeout: float = 15.0) -> dict[str, Any]:
        res = netns_exec(
            self.ns,
            [
                "curl",
                "-sfS",
                "--max-time",
                str(int(timeout)),
                "-X",
                "POST",
                "-H",
                f"Authorization: Bearer {self.token}",
                "-H",
                "Content-Type: application/json",
                "-d",
                json.dumps(body),
                f"http://127.0.0.1:12700{path}",
            ],
            timeout=timeout + 5.0,
        )
        return json.loads(res.stdout)

    def announce(self) -> None:
        self.api_post("/announce", {"include_user_identity": False, "human_consent": False})

    def diag(self) -> dict[str, Any]:
        return self.api_get("/diagnostics/connectivity")

    def gossip_diag(self) -> dict[str, Any]:
        return self.api_get("/diagnostics/gossip")

    def send_dm(self, to_agent: str, msg: str, *, raw_ack_ms: int = 5000) -> dict[str, Any]:
        b64 = base64.b64encode(msg.encode("utf-8")).decode("ascii")
        return self.api_post(
            "/direct/send",
            {
                "agent_id": to_agent,
                "payload": b64,
                "require_durable_app_ack": False,
                "prefer_raw_quic_if_connected": True,
                "raw_quic_receive_ack_ms": raw_ack_ms,
                "stop_fallback_on_raw_error": True,
            },
            timeout=(raw_ack_ms / 1000.0) + 10.0,
        )

    def stop(self) -> None:
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=4.0)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=2.0)
        self._log_fp.close()


class X0xNetnsLab:
    """Isolated multi-netns WAN + NAT/FW lab for real x0xd daemons."""

    def __init__(self, scenario: str, binary: Path, artifacts_dir: Path) -> None:
        self.scenario = scenario
        self.binary = binary
        self.artifacts_dir = artifacts_dir
        self.artifacts_dir.mkdir(parents=True, exist_ok=True)
        self.prefix = f"x0m{os.getpid()}_{scenario[:3]}"
        self.network_id = f"x0x-nat-matrix-{scenario}-{os.getpid()}-{int(time.time())}"
        self.namespaces: list[str] = []
        self.daemons: list[X0xdHandle] = []
        self.temp_root = Path(tempfile.mkdtemp(prefix=f"x0x_natm_{scenario}_"))
        self._cleaned = False

    def ns(self, role: str) -> str:
        return f"{self.prefix}_{role}"

    def add_ns(self, role: str) -> str:
        name = self.ns(role)
        sudo_cmd(["ip", "netns", "add", name])
        self.namespaces.append(name)
        etc_dir = Path("/etc/netns") / name
        sudo_cmd(["mkdir", "-p", str(etc_dir)])
        sudo_cmd(
            ["tee", str(etc_dir / "resolv.conf")],
            input_text="nameserver 127.0.0.1\noptions timeout:1 attempts:1\n",
        )
        netns_exec(name, ["sysctl", "-q", "-w", "net.ipv6.conf.all.accept_dad=0"], check=False)
        netns_exec(name, ["sysctl", "-q", "-w", "net.ipv6.conf.default.accept_dad=0"], check=False)
        netns_exec(name, ["ip", "link", "set", "lo", "up"])
        return name

    def enable_forwarding(self, ns_name: str, *, ipv4: bool = True, ipv6: bool = True) -> None:
        if ipv4:
            netns_exec(ns_name, ["sysctl", "-q", "-w", "net.ipv4.ip_forward=1"])
            netns_exec(ns_name, ["sysctl", "-q", "-w", "net.ipv4.conf.all.rp_filter=0"])
            netns_exec(ns_name, ["sysctl", "-q", "-w", "net.ipv4.conf.default.rp_filter=0"])
        if ipv6:
            netns_exec(ns_name, ["sysctl", "-q", "-w", "net.ipv6.conf.all.forwarding=1"])

    def link_veth(
        self,
        ns_a: str,
        if_a: str,
        ns_b: str,
        if_b: str,
        *,
        v4_a: str | None = None,
        v4_b: str | None = None,
        v6_a: str | None = None,
        v6_b: str | None = None,
        mtu: int = 1500,
    ) -> None:
        tmp_a = f"xa{os.getpid() % 10000}_{if_a}"[:15]
        tmp_b = f"xb{os.getpid() % 10000}_{if_b}"[:15]
        sudo_cmd(["ip", "link", "add", tmp_a, "type", "veth", "peer", "name", tmp_b])
        sudo_cmd(["ip", "link", "set", tmp_a, "netns", ns_a])
        sudo_cmd(["ip", "link", "set", tmp_b, "netns", ns_b])
        netns_exec(ns_a, ["ip", "link", "set", tmp_a, "name", if_a])
        netns_exec(ns_b, ["ip", "link", "set", tmp_b, "name", if_b])
        netns_exec(ns_a, ["ip", "link", "set", if_a, "mtu", str(mtu), "up"])
        netns_exec(ns_b, ["ip", "link", "set", if_b, "mtu", str(mtu), "up"])
        if v4_a:
            netns_exec(ns_a, ["ip", "-4", "addr", "add", v4_a, "dev", if_a])
        if v4_b:
            netns_exec(ns_b, ["ip", "-4", "addr", "add", v4_b, "dev", if_b])
        if v6_a:
            netns_exec(ns_a, ["ip", "-6", "addr", "add", v6_a, "dev", if_a, "nodad"])
        if v6_b:
            netns_exec(ns_b, ["ip", "-6", "addr", "add", v6_b, "dev", if_b, "nodad"])

    def add_netem(
        self, ns_name: str, dev: str, *, delay_ms: int = 15, jitter_ms: int = 3, loss_pct: float = 0.5
    ) -> None:
        netns_exec(
            ns_name,
            [
                "tc",
                "qdisc",
                "replace",
                "dev",
                dev,
                "root",
                "netem",
                "delay",
                f"{delay_ms}ms",
                f"{jitter_ms}ms",
                "loss",
                f"{loss_pct}%",
            ],
        )

    def apply_nft(self, ns_name: str, ruleset: str) -> None:
        netns_exec(ns_name, ["nft", "-f", "-"], input_text=ruleset)

    def dump_nft(self, ns_name: str) -> str:
        return netns_exec(ns_name, ["nft", "list", "ruleset"]).stdout

    def build_wan(
        self,
        *,
        include_o1: bool = False,
        include_o2: bool = False,
        rel_v6: bool = False,
        mtu: int = 1500,
    ) -> dict[str, str]:
        # Isolated netns lab has no host uplink; 198.52.x.0/24 is chosen outside
        # RFC 5737 TEST-NET-2 (198.51.100.0/24) and RFC 1918 so x0x/ant-quic
        # treat each distinct /24 WAN segment as globally routable.
        out: dict[str, str] = {}
        wan = self.add_ns("wan")
        self.enable_forwarding(wan, ipv4=True, ipv6=True)
        out["wan"] = wan

        if include_o1:
            o1 = self.add_ns("o1")
            self.link_veth(wan, "w_o1", o1, "v_o1", v4_a="198.52.1.1/24", v4_b="198.52.1.10/24", mtu=mtu)
            netns_exec(o1, ["ip", "-4", "route", "add", "default", "via", "198.52.1.1"])
            netns_exec(o1, ["sysctl", "-q", "-w", "net.ipv6.conf.all.disable_ipv6=1"])
            out["o1"] = o1

        if include_o2:
            o2 = self.add_ns("o2")
            self.link_veth(wan, "w_o2", o2, "v_o2", v4_a="198.52.2.1/24", v4_b="198.52.2.10/24", mtu=mtu)
            netns_exec(o2, ["ip", "-4", "route", "add", "default", "via", "198.52.2.1"])
            netns_exec(o2, ["sysctl", "-q", "-w", "net.ipv6.conf.all.disable_ipv6=1"])
            out["o2"] = o2

        rel = self.add_ns("rel")
        self.link_veth(
            wan,
            "w_rel",
            rel,
            "v_rel",
            v4_a="198.52.3.1/24",
            v4_b="198.52.3.10/24",
            v6_a="3fff:100:3::1/64" if rel_v6 else None,
            v6_b="3fff:100:3::10/64" if rel_v6 else None,
            mtu=mtu,
        )
        netns_exec(rel, ["ip", "-4", "route", "add", "default", "via", "198.52.3.1"])
        if rel_v6:
            netns_exec(rel, ["ip", "-6", "route", "add", "default", "via", "3fff:100:3::1"])
        else:
            netns_exec(rel, ["sysctl", "-q", "-w", "net.ipv6.conf.all.disable_ipv6=1"])
        out["rel"] = rel
        return out

    def add_nat_peer(
        self,
        wan_ns: str,
        side: str,
        nat_mode: str,
        *,
        allow_relay_dnat: bool = False,
        mtu: int = 1500,
        netem: bool = False,
    ) -> tuple[str, str, str, str]:
        idx = 4 if side == "a" else 5
        lan_idx = 1 if side == "a" else 2
        router_ns = self.add_ns(f"r{side}")
        peer_ns = self.add_ns(f"p{side}")
        self.enable_forwarding(router_ns, ipv4=True, ipv6=False)
        netns_exec(router_ns, ["sysctl", "-q", "-w", "net.ipv6.conf.all.disable_ipv6=1"])
        netns_exec(peer_ns, ["sysctl", "-q", "-w", "net.ipv6.conf.all.disable_ipv6=1"])

        wan_ip = f"198.52.{idx}.10"
        peer_ip = f"10.10.{lan_idx}.2"
        self.link_veth(
            wan_ns, f"w_r{side}", router_ns, "wan0", v4_a=f"198.52.{idx}.1/24", v4_b=f"{wan_ip}/24", mtu=mtu
        )
        self.link_veth(
            router_ns, "lan0", peer_ns, "eth0", v4_a=f"10.10.{lan_idx}.1/24", v4_b=f"{peer_ip}/24", mtu=mtu
        )
        netns_exec(router_ns, ["ip", "-4", "route", "add", "default", "via", f"198.52.{idx}.1"])
        netns_exec(peer_ns, ["ip", "-4", "route", "add", "default", "via", f"10.10.{lan_idx}.1"])

        masq_expr = "masquerade fully-random" if nat_mode == "random_edm" else "masquerade"
        dnat_block = ""
        relay_fwd = ""
        if allow_relay_dnat:
            dnat_block = textwrap.dedent(
                f"""\
                    chain prerouting {{
                        type nat hook prerouting priority -100; policy accept;
                        iifname "wan0" ip saddr 198.52.3.10 ip daddr {wan_ip} udp dport 5483 counter dnat to {peer_ip}:5483 comment "relay_dnat"
                    }}
                """
            )
            relay_fwd = '        iifname "wan0" oifname "lan0" ip saddr 198.52.3.10 counter accept comment "relay_forward"\n'

        ruleset = (
            "flush ruleset\n"
            "table ip nat {\n"
            f"{dnat_block}"
            "    chain postrouting {\n"
            "        type nat hook postrouting priority 100; policy accept;\n"
            f'        oifname "wan0" ip saddr 10.10.{lan_idx}.0/24 meta l4proto udp counter {masq_expr} comment "nat_masq"\n'
            "    }\n"
            "}\n"
            "table ip filter {\n"
            "    chain input {\n"
            "        type filter hook input priority 0; policy drop;\n"
            '        iif "lo" accept\n'
            '        iifname "wan0" meta l4proto udp counter drop comment "nat_unsolicited_drop"\n'
            "    }\n"
            "    chain forward {\n"
            "        type filter hook forward priority 0; policy drop;\n"
            '        iifname "lan0" oifname "wan0" counter accept comment "nat_outbound"\n'
            f"{relay_fwd}"
            '        iifname "wan0" oifname "lan0" ct state established,related counter accept comment "nat_established"\n'
            '        iifname "wan0" oifname "lan0" counter drop comment "nat_unsolicited_drop"\n'
            "    }\n"
            "}\n"
        )
        self.apply_nft(router_ns, ruleset)
        if netem:
            self.add_netem(router_ns, "wan0", delay_ms=15, jitter_ms=3, loss_pct=0.5)
        return router_ns, peer_ns, wan_ip, peer_ip

    def start_daemon(
        self,
        name: str,
        ns_name: str,
        *,
        bind_address: str,
        bootstrap_peers: list[str],
        relay_service_enabled: bool | None = None,
        wait_ready: bool = True,
    ) -> X0xdHandle:
        work_dir = self.temp_root / name
        work_dir.mkdir(parents=True, exist_ok=True)
        cfg = render_x0xd_config(
            data_dir=work_dir / "data",
            identity_dir=work_dir / "identity",
            bind_address=bind_address,
            network_id=self.network_id,
            bootstrap_peers=bootstrap_peers,
            relay_service_enabled=relay_service_enabled,
        )
        log_path = self.artifacts_dir / f"{self.scenario}_{name}.log"
        handle = X0xdHandle(name, ns_name, self.binary, cfg, work_dir, log_path)
        self.daemons.append(handle)
        if wait_ready:
            handle.wait_ready()
        return handle

    def dump_diagnostics(self) -> None:
        diag_path = self.artifacts_dir / f"{self.scenario}_diagnostics.txt"
        lines: list[str] = []
        for ns_name in self.namespaces:
            lines.append(f"=== {ns_name} ===")
            for cmd in (["ip", "addr"], ["ip", "route"], ["ip", "-6", "route"], ["nft", "list", "ruleset"]):
                res = netns_exec(ns_name, cmd, check=False)
                lines.append(f"$ {' '.join(cmd)}\n{res.stdout}")
        diag_path.write_text("\n".join(lines), encoding="utf-8")

    def cleanup(self) -> None:
        if self._cleaned:
            return
        self._cleaned = True
        for d in self.daemons:
            try:
                d.stop()
            except Exception:
                pass
        for ns_name in reversed(self.namespaces):
            sudo_cmd(["ip", "netns", "del", ns_name], check=False)
            sudo_cmd(["rm", "-rf", f"/etc/netns/{ns_name}"], check=False)
        shutil.rmtree(self.temp_root, ignore_errors=True)

    def __enter__(self) -> X0xNetnsLab:
        self._prev_sigterm = signal.getsignal(signal.SIGTERM)
        self._prev_sigint = signal.getsignal(signal.SIGINT)

        def _handle_sig(signum: int, _frame: Any) -> None:
            self.cleanup()
            raise SystemExit(128 + signum)

        signal.signal(signal.SIGTERM, _handle_sig)
        signal.signal(signal.SIGINT, _handle_sig)
        atexit.register(self.cleanup)
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if exc_type is not None:
            try:
                self.dump_diagnostics()
            except Exception:
                pass
        self.cleanup()
        atexit.unregister(self.cleanup)
        signal.signal(signal.SIGTERM, self._prev_sigterm)
        signal.signal(signal.SIGINT, self._prev_sigint)


def peer_transport_generation(diag: dict[str, Any], peer_machine_id: str) -> int | None:
    for row in diag.get("per_peer_transport", []):
        if row.get("peer_id") == peer_machine_id and row.get("connected"):
            gen = row.get("generation")
            return int(gen) if gen is not None else None
    return None


def migration_paths_probed(diag: dict[str, Any]) -> int:
    val = diag.get("migration", {}).get("paths_probed")
    return int(val) if val is not None else 0


def migration_successful_side(diag_a: dict[str, Any], diag_b: dict[str, Any]) -> str | None:
    if int(diag_a.get("migration", {}).get("successful") or 0) >= 1:
        return "a"
    if int(diag_b.get("migration", {}).get("successful") or 0) >= 1:
        return "b"
    return None


def stage3_failover_order(migrated_side: str) -> tuple[str, str]:
    return ("a", "b") if migrated_side == "a" else ("b", "a")


# ant-quic does not cancel abandoned 30s Stage-1 direct handshakes on relay fallback; hold +2s past timeout before unblocking.
X3_STALE_HANDSHAKE_HOLD_S = 32.0
X3_STALE_HANDSHAKE_MAX_WAIT_S = 60.0
# ant-quic arms the 0x50C7 standby relay path at Timer::PathValidation (~3*PTO ~= 3.07s after promotion; relay_punch_migration.rs:476-482).
X3_STANDBY_ARM_WAIT_S = 4.0
_X3_VALIDATED_CANDIDATE_MARKER = "Establishing connection to validated candidate"
_X3_LOG_TS_RE = re.compile(
    r"^(?:\x1b\[[0-9;]*m)*(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?Z\b"
)


def _format_utc_ts(ts: float | None) -> str:
    if ts is None:
        return "none"
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_last_direct_handshake_wallclock(log_paths: list[Path]) -> float | None:
    latest: float | None = None
    for path in log_paths:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            if _X3_VALIDATED_CANDIDATE_MARKER not in line:
                continue
            match = _X3_LOG_TS_RE.match(line)
            if not match:
                continue
            frac = (match.group(2) or "")[:6].ljust(6, "0")
            try:
                ts = datetime.fromisoformat(f"{match.group(1)}.{frac}+00:00").timestamp()
            except ValueError:
                continue
            if latest is None or ts > latest:
                latest = ts
    return latest


def wait_x3_stale_handshakes_expired(
    last_trigger_mono: float | Any | None,
    *,
    log_paths: list[Path] | None = None,
    hold_s: float = X3_STALE_HANDSHAKE_HOLD_S,
    max_wait_s: float = X3_STALE_HANDSHAKE_MAX_WAIT_S,
    interval_s: float = 0.5,
    now_fn: Any = time.monotonic,
    wall_now_fn: Any = time.time,
    sleep_fn: Any = time.sleep,
) -> tuple[float, str]:
    start_mono = now_fn()
    waited_s = 0.0
    used_log = False
    saw_skewed_log = False
    while True:
        remaining = 0.0
        trigger_mono = last_trigger_mono() if callable(last_trigger_mono) else last_trigger_mono
        if trigger_mono is not None:
            remaining = max(remaining, (trigger_mono + hold_s) - now_fn())
        last_log_wall: float | None = None
        if log_paths:
            last_log_wall = parse_last_direct_handshake_wallclock(log_paths)
            if last_log_wall is not None:
                wall_now = wall_now_fn()
                if last_log_wall <= wall_now + 5.0:
                    used_log = True
                    remaining = max(remaining, (last_log_wall + hold_s) - wall_now)
                else:
                    saw_skewed_log = True
        source = "log" if used_log else "trigger"
        if remaining <= 1e-9:
            if log_paths is not None and not used_log:
                reason = "future_clock_skew" if saw_skewed_log else "no_log_timestamp"
                print(
                    f"WARN: x3 stale-handshake hold fell back to monotonic trigger "
                    f"(reason={reason}, last_log_ts={_format_utc_ts(last_log_wall)}, "
                    f"last_trigger_mono={trigger_mono})",
                    file=sys.stderr,
                )
            return waited_s, source
        elapsed = max(waited_s, now_fn() - start_mono)
        budget_left = max_wait_s - elapsed
        if budget_left <= 1e-9:
            raise AssertionFailure(
                f"x3 stale-handshake hold exceeded {max_wait_s:.1f}s cap "
                f"(waited={elapsed:.2f}s, remaining={remaining:.2f}s, hold_s={hold_s:.1f}s, "
                f"source={source}, last_log_ts={_format_utc_ts(last_log_wall)}, "
                f"last_trigger_mono={trigger_mono})"
            )
        step = min(interval_s, remaining, budget_left)
        sleep_fn(step)
        waited_s += step


def wait_x3_standby_armed(
    migrated_at_mono: float,
    *,
    arm_wait_s: float = X3_STANDBY_ARM_WAIT_S,
    now_fn: Any = time.monotonic,
    sleep_fn: Any = time.sleep,
) -> float:
    remaining = (migrated_at_mono + arm_wait_s) - now_fn()
    if remaining <= 1e-9:
        return 0.0
    sleep_fn(remaining)
    return remaining


def wait_x3_stage1_settled(
    sample_fn: Any,
    peer_a_machine_id: str,
    peer_b_machine_id: str,
    fallback_connect_fn: Any,
    *,
    connect_timeout_s: float = 22.0,
    fallback_wait_s: float = 25.0,
    settle_timeout_s: float = 20.0,
    single_session_grace_s: float = 4.0,
    interval_s: float = 0.5,
    now_fn: Any = time.monotonic,
    sleep_fn: Any = time.sleep,
) -> tuple[int, int]:
    def sample_state() -> tuple[int | None, int | None, int, int]:
        diag_a, diag_b, rel_diag = sample_fn()
        gen_a = peer_transport_generation(diag_a, peer_b_machine_id)
        gen_b = peer_transport_generation(diag_b, peer_a_machine_id)
        rel_sessions = int(rel_diag.get("relay", {}).get("sessions") or 0)
        probed_total = migration_paths_probed(diag_a) + migration_paths_probed(diag_b)
        return gen_a, gen_b, rel_sessions, probed_total

    max_gen_a: int | None = None
    max_gen_b: int | None = None
    gen_history: list[tuple[int | None, int | None]] = []
    drop_unprobed = False

    def record_gens(gen_a: int | None, gen_b: int | None) -> None:
        nonlocal max_gen_a, max_gen_b, drop_unprobed
        fell_back = (
            (gen_a is not None and max_gen_a is not None and gen_a < max_gen_a)
            or (gen_b is not None and max_gen_b is not None and gen_b < max_gen_b)
        )
        if (gen_a is not None and gen_b is not None) or fell_back:
            pair = (gen_a, gen_b)
            if not gen_history or gen_history[-1] != pair:
                gen_history.append(pair)
                # Re-promoted connections respawn migration (ant-quic#437); wait for a new probe.
                drop_unprobed = fell_back
        if gen_a is not None and gen_b is not None:
            max_gen_a = gen_a if max_gen_a is None else max(max_gen_a, gen_a)
            max_gen_b = gen_b if max_gen_b is None else max(max_gen_b, gen_b)

    def wait_connected(timeout_s: float) -> tuple[int, int, int, int] | None:
        deadline = now_fn() + timeout_s
        last_err: Exception | None = None
        while now_fn() < deadline:
            try:
                gen_a, gen_b, rel_sessions, probed_total = sample_state()
                last_err = None
                record_gens(gen_a, gen_b)
                if gen_a is not None and gen_b is not None and rel_sessions >= 1:
                    return gen_a, gen_b, rel_sessions, probed_total
            except InfraError as exc:
                last_err = exc
            sleep_fn(interval_s)
        if last_err is not None:
            raise AssertionFailure(f"x3 Stage 1 connect wait failed: {last_err}")
        return None

    initial = wait_connected(connect_timeout_s)
    if initial is None:
        fallback_connect_fn()
        initial = wait_connected(fallback_wait_s)
        if initial is None:
            raise AssertionFailure(
                f"timed out after {fallback_wait_s}s waiting for x3 Stage 1 relayed connection"
            )

    tracked_gens = (initial[0], initial[1])
    probed_baseline = initial[3] if drop_unprobed else 0
    probe_observed_at: float | None = None
    deadline = now_fn() + settle_timeout_s
    last_snapshot: tuple[int | None, int | None, int, int] = initial
    last_err: Exception | None = None

    while deadline - now_fn() > 1e-9:
        try:
            gen_a, gen_b, rel_sessions, probed_total = sample_state()
            last_snapshot = (gen_a, gen_b, rel_sessions, probed_total)
            last_err = None
        except InfraError as exc:
            last_err = exc
            remaining = deadline - now_fn()
            if remaining <= 1e-9:
                break
            sleep_fn(min(interval_s, remaining))
            continue

        record_gens(gen_a, gen_b)
        if gen_a is not None and gen_b is not None and rel_sessions >= 1:
            current_gens = (gen_a, gen_b)
            if current_gens != tracked_gens:
                tracked_gens = current_gens
                probed_baseline = probed_total
                probe_observed_at = None
            if probed_total > probed_baseline:
                drop_unprobed = False
                if probe_observed_at is None:
                    probe_observed_at = now_fn()
                if now_fn() - probe_observed_at >= single_session_grace_s:
                    return tracked_gens
        remaining = deadline - now_fn()
        if remaining <= 1e-9:
            break
        sleep_fn(min(interval_s, remaining))

    extra = f", last_err={last_err}" if last_err is not None else ""
    if drop_unprobed:
        raise AssertionFailure(
            f"timed out after {settle_timeout_s}s waiting for x3 Stage 1 migration task to settle: "
            f"superseded connection was re-promoted (WinnerUnavailableFallback/FollowArbiter, "
            f"see peer lifecycle logs) and no new migration probe followed (ant-quic#437) "
            f"(last={last_snapshot}, gen_history={gen_history}{extra})"
        )
    raise AssertionFailure(
        f"timed out after {settle_timeout_s}s waiting for x3 Stage 1 migration task to settle "
        f"(last={last_snapshot}, gen_history={gen_history}{extra})"
    )


def _wait_external_addr(node: X0xdHandle, expected_ip: str, timeout_s: float = 20.0) -> str:
    prefix = f"{expected_ip}:"

    def check() -> str | None:
        for addr in node.diag().get("external_addrs", []):
            if str(addr).startswith(prefix):
                return str(addr)
        return None

    return wait_until(
        check,
        timeout_s,
        interval_s=0.3,
        desc=f"{node.name} observed external address {expected_ip}",
    )


def _wait_gossip_discover(
    src: X0xdHandle,
    target: X0xdHandle,
    timeout_s: float = 35.0,
    *,
    required_addr_prefix: str | None = None,
) -> None:
    deadline = time.monotonic() + timeout_s
    step = 0
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        try:
            if step % 3 == 0:
                src.announce()
                target.announce()
            discovered = src.api_get("/agents/discovered").get("agents", [])
            for entry in discovered:
                if entry.get("agent_id") != target.agent_id:
                    continue
                if required_addr_prefix is None or any(
                    str(addr).startswith(required_addr_prefix) for addr in entry.get("addresses", [])
                ):
                    return
            last_err = None
        except InfraError as exc:
            last_err = exc
        step += 1
        time.sleep(1.5)
    extra = f" (last_err={last_err})" if last_err is not None else ""
    raise AssertionFailure(f"{src.name} failed to discover {target.name} via gossip within {timeout_s}s{extra}")


# ---------------------------------------------------------------------------
# x0xd NAT-Matrix Scenarios
# ---------------------------------------------------------------------------


def run_x1_cone_to_cone_direct(binary: Path, artifacts: Path) -> dict[str, Any]:
    """X1: Cone <-> Cone x0xd gossip discovery, Phase 3 /diagnostics/connectivity, direct DMs."""
    with X0xNetnsLab("x1", binary, artifacts) as lab:
        core = lab.build_wan(include_o1=False, include_o2=False, rel_v6=False)
        _, pa_ns, _, _ = lab.add_nat_peer(core["wan"], "a", "port_restricted")
        _, pb_ns, _, _ = lab.add_nat_peer(core["wan"], "b", "port_restricted")

        # Coordinator C has relay disabled so A <-> B must punch directly.
        coord = lab.start_daemon(
            "coord",
            core["rel"],
            bind_address="0.0.0.0:5483",
            bootstrap_peers=[],
            relay_service_enabled=False,
        )
        da = lab.start_daemon(
            "peer_a", pa_ns, bind_address="0.0.0.0:5483", bootstrap_peers=["198.52.3.10:5483"]
        )
        db = lab.start_daemon(
            "peer_b", pb_ns, bind_address="0.0.0.0:5483", bootstrap_peers=["198.52.3.10:5483"]
        )

        _wait_gossip_discover(da, db, timeout_s=35.0)
        _wait_gossip_discover(db, da, timeout_s=20.0)

        conn_resp = da.api_post("/agents/connect", {"agent_id": db.agent_id}, timeout=30.0)
        assert_connect_ok(conn_resp, "X1")
        wait_until(
            lambda: any(
                p.get("peer_id") == db.machine_id and p.get("connected")
                for p in da.diag().get("per_peer_transport", [])
            ),
            20.0,
            desc="x1 direct connection peer_a -> peer_b",
        )

        diag_a = da.diag()
        diag_b = db.diag()
        if "migration" not in diag_a:
            raise AssertionFailure(f"X1 /diagnostics/connectivity missing Phase 3 'migration' field: {diag_a}")
        conn_a = diag_a.get("connections", {})
        conn_b = diag_b.get("connections", {})
        # A hole-punched inbound connection increments active/connected_peers without incrementing
        # direct_connections; require >=2 active peers, >=1 direct, 0 relayed, and 0 bytes on coord.
        for label, conn in (("peer_a", conn_a), ("peer_b", conn_b)):
            if (
                int(conn.get("connected_peers", 0)) < 2
                or int(conn.get("direct", 0)) < 1
                or int(conn.get("relayed", 0)) != 0
            ):
                raise AssertionFailure(f"X1 {label} expected >=2 peers, >=1 direct, 0 relayed: {conn}")

        dm_ab = da.send_dm(db.agent_id, "x1-direct-ab")
        dm_ba = db.send_dm(da.agent_id, "x1-direct-ba")
        assert_dm_raw_quic(dm_ab, "X1 direct DM A->B")
        assert_dm_raw_quic(dm_ba, "X1 direct DM B->A")

        coord_relay = coord.diag().get("relay", {})
        if int(coord_relay.get("sessions", 0)) != 0 or int(coord_relay.get("bytes_forwarded", 0)) != 0:
            raise AssertionFailure(f"X1 coordinator unexpectedly relayed traffic: {coord_relay}")

        return {
            "dm_ab_path": dm_ab.get("path"),
            "dm_ba_path": dm_ba.get("path"),
            "connections_a": conn_a,
            "connections_b": conn_b,
            "migration": diag_a.get("migration"),
        }


def run_x2_auto_promote_and_hard_to_hard(binary: Path, artifacts: Path) -> dict[str, Any]:
    """X2: x0xd PublicAutoPromoteTracker community relay auto-promotion + Hard <-> Hard 1,280 B MTU."""
    with X0xNetnsLab("x2", binary, artifacts) as lab:
        core = lab.build_wan(include_o1=True, include_o2=True, rel_v6=False, mtu=1280)
        _, pa_ns, _, _ = lab.add_nat_peer(core["wan"], "a", "random_edm", mtu=1280, netem=True)
        _, pb_ns, _, _ = lab.add_nat_peer(core["wan"], "b", "random_edm", mtu=1280, netem=True)

        lab.start_daemon(
            "o1", core["o1"], bind_address="0.0.0.0:5483", bootstrap_peers=[], relay_service_enabled=False
        )
        lab.start_daemon(
            "o2", core["o2"], bind_address="0.0.0.0:5483", bootstrap_peers=[], relay_service_enabled=False
        )
        # Community node R leaves relay_service_enabled UNSET so PublicAutoPromoteTracker
        # must observe inbound dial-back reachability and self-promote after 30 consecutive
        # 30 s positive ticks (15 min stability gate).
        comm = lab.start_daemon(
            "comm_rel",
            core["rel"],
            bind_address="0.0.0.0:5483",
            bootstrap_peers=["198.52.1.10:5483", "198.52.2.10:5483"],
            relay_service_enabled=None,
        )

        # Wait up to 17 min (900 s gate + 120 s startup/probe headroom) for 30 consecutive 30 s ticks.
        def check_promoted() -> dict[str, Any] | None:
            gdiag = comm.gossip_diag()
            cdiag = comm.diag()
            participation = gdiag.get("participation", {})
            if (
                participation.get("auto_promoted") is True
                and participation.get("mode") == "leaf"
                and participation.get("reason") == "auto_promoted_relay"
                and cdiag.get("services", {}).get("relay_enabled") is True
            ):
                return {"gossip": gdiag.get("participation"), "services": cdiag.get("services")}
            return None

        promo_snap = wait_until(
            check_promoted, 1020.0, interval_s=5.0, desc="x2 PublicAutoPromoteTracker API promotion"
        )

        da = lab.start_daemon(
            "hard_a",
            pa_ns,
            bind_address="0.0.0.0:5483",
            bootstrap_peers=["198.52.1.10:5483", "198.52.2.10:5483", "198.52.3.10:5483"],
        )
        db = lab.start_daemon(
            "hard_b",
            pb_ns,
            bind_address="0.0.0.0:5483",
            bootstrap_peers=["198.52.1.10:5483", "198.52.2.10:5483", "198.52.3.10:5483"],
        )

        _wait_gossip_discover(da, db, timeout_s=35.0)
        _wait_gossip_discover(db, da, timeout_s=20.0)

        conn_resp = da.api_post("/agents/connect", {"agent_id": db.agent_id}, timeout=45.0)
        assert_connect_ok(conn_resp, "X2")
        wait_until(
            lambda: any(
                p.get("peer_id") == db.machine_id and p.get("connected")
                for p in da.diag().get("per_peer_transport", [])
            ),
            25.0,
            desc="x2 Hard <-> Hard relayed connection via auto-promoted community relay",
        )

        comm_bytes_before = int(comm.diag().get("relay", {}).get("bytes_forwarded", 0))
        payload_ab = "x2-1280-ab-" + ("A" * 4085)
        payload_ba = "x2-1280-ba-" + ("B" * 4085)
        dm1 = da.send_dm(db.agent_id, payload_ab)
        dm2 = db.send_dm(da.agent_id, payload_ba)
        assert_dm_raw_quic(dm1, "X2 4KB Hard<->Hard DM A->B")
        assert_dm_raw_quic(dm2, "X2 4KB Hard<->Hard DM B->A")

        comm_relay_after = comm.diag().get("relay", {})
        sessions_after = int(comm_relay_after.get("sessions", 0))
        bytes_delta = int(comm_relay_after.get("bytes_forwarded", 0)) - comm_bytes_before
        if sessions_after < 2 or bytes_delta <= 0:
            raise AssertionFailure(
                f"X2 auto-promoted community relay did not forward Hard<->Hard pair traffic: "
                f"sessions={sessions_after}, bytes_delta={bytes_delta}, relay={comm_relay_after}"
            )

        peer_row = assert_peer_mtu_healthy(da.diag(), db.machine_id, max_mtu=1280, label="X2")

        return {
            "promoted_to_relay": True,
            "promotion": promo_snap,
            "community_relay_sessions": sessions_after,
            "community_relay_bytes_delta": bytes_delta,
            "dm1_path": dm1.get("path"),
            "dm2_path": dm2.get("path"),
            "payload_bytes": len(payload_ab),
            "current_mtu": peer_row.get("current_mtu"),
            "black_holes_detected": peer_row.get("black_holes_detected"),
        }


def run_x3_relay_to_direct_and_failover(binary: Path, artifacts: Path) -> dict[str, Any]:
    """X3: x0xd live MASQUE Hybrid Relay -> Direct (0x50C6) -> Direct Blackhole Standby Failover (0x50C7)."""
    with X0xNetnsLab("x3", binary, artifacts) as lab:
        core = lab.build_wan(include_o1=False, include_o2=False, rel_v6=False, mtu=1280)
        _, pa_ns, wan_a, _ = lab.add_nat_peer(
            core["wan"], "a", "port_restricted", allow_relay_dnat=True, mtu=1280, netem=True
        )
        _, pb_ns, wan_b, _ = lab.add_nat_peer(
            core["wan"], "b", "port_restricted", allow_relay_dnat=True, mtu=1280, netem=True
        )

        def set_direct_block(blocked: bool) -> None:
            action = "drop" if blocked else "accept"
            tag = "direct_block" if blocked else "direct_allow"
            lab.apply_nft(
                core["wan"],
                textwrap.dedent(
                    f"""\
                    flush ruleset
                    table ip x3_gate {{
                        chain forward {{
                            type filter hook forward priority 0; policy accept;
                            ip saddr {wan_a} ip daddr {wan_b} counter {action} comment "{tag}_ab"
                            ip saddr {wan_b} ip daddr {wan_a} counter {action} comment "{tag}_ba"
                        }}
                    }}
                    """
                ),
            )

        set_direct_block(True)

        rel = lab.start_daemon(
            "relay", core["rel"], bind_address="0.0.0.0:5483", bootstrap_peers=[], relay_service_enabled=True
        )
        da = lab.start_daemon(
            "peer_a",
            pa_ns,
            bind_address="0.0.0.0:5483",
            bootstrap_peers=["198.52.3.10:5483"],
            wait_ready=False,
        )
        db = lab.start_daemon(
            "peer_b",
            pb_ns,
            bind_address="0.0.0.0:5483",
            bootstrap_peers=["198.52.3.10:5483"],
            wait_ready=False,
        )
        da.wait_ready()
        db.wait_ready()

        _wait_external_addr(da, wan_a)
        _wait_external_addr(db, wan_b)
        _wait_gossip_discover(da, db, timeout_s=35.0, required_addr_prefix=f"{wan_b}:")
        _wait_gossip_discover(db, da, timeout_s=20.0, required_addr_prefix=f"{wan_a}:")
        last_direct_trigger = time.monotonic()

        def fallback_connect() -> None:
            nonlocal last_direct_trigger
            last_direct_trigger = time.monotonic()
            resp = da.api_post("/agents/connect", {"agent_id": db.agent_id}, timeout=30.0)
            assert_connect_ok(resp, "X3")

        settled_gen_a, _ = wait_x3_stage1_settled(
            lambda: (da.diag(), db.diag(), rel.diag()),
            da.machine_id,
            db.machine_id,
            fallback_connect,
        )

        conn_resp = da.api_post("/agents/connect", {"agent_id": db.agent_id}, timeout=30.0)
        assert_connect_ok(conn_resp, "X3")
        if peer_transport_generation(da.diag(), db.machine_id) != settled_gen_a:
            last_direct_trigger = time.monotonic()

        rel_bytes_s1_before = int(rel.diag().get("relay", {}).get("bytes_forwarded", 0))
        pre_dm1 = da.send_dm(db.agent_id, "x3-relayed-1-" + ("R" * 512))
        pre_dm2 = db.send_dm(da.agent_id, "x3-relayed-2-" + ("R" * 512))
        assert_dm_raw_quic(pre_dm1, "X3 Stage 1 relayed DM A->B")
        assert_dm_raw_quic(pre_dm2, "X3 Stage 1 relayed DM B->A")
        rel_bytes_s1_delta = int(rel.diag().get("relay", {}).get("bytes_forwarded", 0)) - rel_bytes_s1_before
        if rel_bytes_s1_delta <= 0:
            raise AssertionFailure("X3 Stage 1 relay forwarded 0 bytes during relayed DMs")

        gen_a_before_hold = peer_transport_generation(da.diag(), db.machine_id)
        if gen_a_before_hold is None:
            raise AssertionFailure("X3 Stage 1 peer_a generation for peer_b was None")

        hold_waited_s, hold_source = wait_x3_stale_handshakes_expired(
            last_direct_trigger,
            log_paths=[da.log_path, db.log_path],
        )

        gen_a_before = peer_transport_generation(da.diag(), db.machine_id)
        if gen_a_before is None or gen_a_before != gen_a_before_hold:
            raise AssertionFailure(
                f"X3 Stage 1 peer_a generation for peer_b changed during stale-handshake hold "
                f"(before_hold={gen_a_before_hold}, after_hold={gen_a_before})"
            )

        set_direct_block(False)
        try:
            migrated_side = wait_until(
                lambda: migration_successful_side(da.diag(), db.diag()),
                35.0,
                interval_s=0.5,
                desc="x3 Stage 2 AQPM 0x50C6 relay->direct migration",
            )
        except AssertionFailure as exc:
            diag_a = da.diag()
            diag_b = db.diag()
            diag_r = rel.diag()
            raise AssertionFailure(
                f"{exc}; migration_a={diag_a.get('migration')}, migration_b={diag_b.get('migration')}, "
                f"connections_a={diag_a.get('connections')}, connections_b={diag_b.get('connections')}, "
                f"relay={diag_r.get('relay')}"
            ) from exc
        migrated_at_mono = time.monotonic()

        wait_until(
            lambda: parse_nft_counter(lab.dump_nft(core["wan"]), "direct_allow_ab")[0] >= 2
            and parse_nft_counter(lab.dump_nft(core["wan"]), "direct_allow_ba")[0] >= 2,
            5.0,
            interval_s=0.1,
            desc="x3 Stage 2 direct WAN path activation",
        )

        wan_before = lab.dump_nft(core["wan"])
        direct_ab_before, direct_ab_bytes_before = parse_nft_counter(wan_before, "direct_allow_ab")
        direct_ba_before, direct_ba_bytes_before = parse_nft_counter(wan_before, "direct_allow_ba")
        rel_bytes_s2_before = int(rel.diag().get("relay", {}).get("bytes_forwarded", 0))
        for i in range(1, 3):
            assert_dm_raw_quic(da.send_dm(db.agent_id, f"x3-direct-ab-{i}-" + ("D" * 1500)), f"X3 Stage 2 DM A->B #{i}")
            assert_dm_raw_quic(db.send_dm(da.agent_id, f"x3-direct-ba-{i}-" + ("D" * 1500)), f"X3 Stage 2 DM B->A #{i}")
        wan_after = lab.dump_nft(core["wan"])
        direct_ab_after, direct_ab_bytes_after = parse_nft_counter(wan_after, "direct_allow_ab")
        direct_ba_after, direct_ba_bytes_after = parse_nft_counter(wan_after, "direct_allow_ba")
        direct_ab_delta = direct_ab_after - direct_ab_before
        direct_ba_delta = direct_ba_after - direct_ba_before
        direct_bytes_delta = (direct_ab_bytes_after - direct_ab_bytes_before) + (
            direct_ba_bytes_after - direct_ba_bytes_before
        )
        rel_bytes_s2_delta = int(rel.diag().get("relay", {}).get("bytes_forwarded", 0)) - rel_bytes_s2_before
        if direct_ab_delta < 2 or direct_ba_delta < 2 or direct_bytes_delta < 5000:
            raise AssertionFailure(
                f"X3 Stage 2 direct DMs did not traverse direct WAN path: "
                f"ab_delta={direct_ab_delta}, ba_delta={direct_ba_delta}, "
                f"direct_bytes_delta={direct_bytes_delta}, rel_bytes_delta={rel_bytes_s2_delta}"
            )
        if rel_bytes_s2_delta >= direct_bytes_delta:
            raise AssertionFailure(
                f"X3 Stage 2 DMs still dominated by relay instead of migrated direct path: "
                f"direct_bytes_delta={direct_bytes_delta}, rel_bytes_delta={rel_bytes_s2_delta}"
            )

        gen_a_mid = peer_transport_generation(da.diag(), db.machine_id)
        assert_generation_preserved(gen_a_before, gen_a_mid, "X3 Stage 2 migration")

        standby_arm_waited_s = wait_x3_standby_armed(migrated_at_mono)
        set_direct_block(True)
        rel_bytes_s3_before = int(rel.diag().get("relay", {}).get("bytes_forwarded", 0))
        block_before = parse_nft_counter(lab.dump_nft(core["wan"]), "direct_block")[0]
        failover_ab_ok = 0
        failover_ba_ok = 0
        first_side, second_side = stage3_failover_order(migrated_side)
        peers_by_side = {"a": (da, db, "ab", "A->B"), "b": (db, da, "ba", "B->A")}
        for i in range(1, 5):
            for side in (first_side, second_side):
                sender, receiver, tag, label = peers_by_side[side]
                resp = sender.send_dm(receiver.agent_id, f"x3-failover-{tag}-{i}-" + ("F" * 768), raw_ack_ms=6000)
                assert_dm_raw_quic(resp, f"X3 Stage 3 failover DM {label} #{i}")
                if side == "a":
                    failover_ab_ok += 1
                else:
                    failover_ba_ok += 1

        block_delta = parse_nft_counter(lab.dump_nft(core["wan"]), "direct_block")[0] - block_before
        rel_bytes_s3_delta = int(rel.diag().get("relay", {}).get("bytes_forwarded", 0)) - rel_bytes_s3_before
        gen_a_after = peer_transport_generation(da.diag(), db.machine_id)
        if block_delta <= 0:
            raise AssertionFailure(f"X3 Stage 3 direct_block counter did not increase (delta={block_delta})")
        if rel_bytes_s3_delta <= 0:
            raise AssertionFailure(
                f"X3 Stage 3 standby relay forwarded 0 bytes during direct blackhole (delta={rel_bytes_s3_delta})"
            )
        assert_generation_preserved(gen_a_before, gen_a_after, "X3 Stage 3 standby failover")

        return {
            "gen_a_before": gen_a_before,
            "gen_a_after_migrate": gen_a_mid,
            "gen_a_after_failover": gen_a_after,
            "generation_preserved": True,
            "migrated_side": migrated_side,
            "stage1_relay_bytes_delta": rel_bytes_s1_delta,
            "stage1_stale_handshake_hold_s": round(hold_waited_s, 2),
            "stage1_hold_source": hold_source,
            "stage2_direct_ab_delta": direct_ab_delta,
            "stage2_direct_ba_delta": direct_ba_delta,
            "stage2_direct_bytes_delta": direct_bytes_delta,
            "stage2_relay_bytes_delta": rel_bytes_s2_delta,
            "stage3_standby_arm_wait_s": round(standby_arm_waited_s, 2),
            "stage3_direct_block_delta": block_delta,
            "stage3_standby_relay_bytes_delta": rel_bytes_s3_delta,
            "migration_a": da.diag().get("migration"),
            "migration_b": db.diag().get("migration"),
            "failover_ab_ok": failover_ab_ok,
            "failover_ba_ok": failover_ba_ok,
        }


def run_x4_v4_only_to_v6_only_bridge(binary: Path, artifacts: Path) -> dict[str, Any]:
    """X4: IPv4-Only x0xd <-> IPv6-Only x0xd bridged via Dual-Stack x0xd MASQUE Relay."""
    with X0xNetnsLab("x4", binary, artifacts) as lab:
        core = lab.build_wan(include_o1=False, include_o2=False, rel_v6=True)
        _, pa_ns, _, _ = lab.add_nat_peer(core["wan"], "a", "port_restricted")

        # Pure IPv6-only peer namespace (zero IPv4 address or route).
        pb_ns = lab.add_ns("v6only_b")
        lab.link_veth(core["wan"], "w_v6b", pb_ns, "eth0", v6_a="3fff:100:2::1/64", v6_b="3fff:100:2::10/64")
        netns_exec(pb_ns, ["ip", "-6", "route", "add", "default", "via", "3fff:100:2::1"])

        ds_relay = lab.start_daemon(
            "ds_relay", core["rel"], bind_address="[::]:5483", bootstrap_peers=[], relay_service_enabled=True
        )
        da = lab.start_daemon(
            "v4_peer", pa_ns, bind_address="0.0.0.0:5483", bootstrap_peers=["198.52.3.10:5483"]
        )
        db = lab.start_daemon(
            "v6_peer", pb_ns, bind_address="[::]:5483", bootstrap_peers=["[3fff:100:3::10]:5483"]
        )

        _wait_gossip_discover(da, db, timeout_s=35.0)
        _wait_gossip_discover(db, da, timeout_s=20.0)
        conn_resp = da.api_post("/agents/connect", {"agent_id": db.agent_id}, timeout=30.0)
        assert_connect_ok(conn_resp, "X4")

        wait_until(
            lambda: any(
                p.get("peer_id") == db.machine_id and p.get("connected")
                for p in da.diag().get("per_peer_transport", [])
            ),
            25.0,
            desc="x4 v4-only -> v6-only MASQUE bridge connection",
        )

        rel_bytes_before = int(ds_relay.diag().get("relay", {}).get("bytes_forwarded", 0))
        dm_ab = da.send_dm(db.agent_id, "x4-v4-to-v6-" + ("V" * 1024))
        dm_ba = db.send_dm(da.agent_id, "x4-v6-to-v4-" + ("V" * 1024))
        assert_dm_raw_quic(dm_ab, "X4 bridged DM v4->v6")
        assert_dm_raw_quic(dm_ba, "X4 bridged DM v6->v4")

        rel_bytes_delta = int(ds_relay.diag().get("relay", {}).get("bytes_forwarded", 0)) - rel_bytes_before
        if rel_bytes_delta <= 0:
            raise AssertionFailure("X4 dual-stack relay forwarded 0 bytes during v4<->v6 DMs")

        return {
            "dm_v4_to_v6_path": dm_ab.get("path"),
            "dm_v6_to_v4_path": dm_ba.get("path"),
            "bridge_relay_bytes_delta": rel_bytes_delta,
            "connections_v4": da.diag().get("connections"),
            "connections_v6": db.diag().get("connections"),
        }


SCENARIOS = {
    "x1": ("x0xd Cone <-> Cone Direct Punch + Diagnostics", run_x1_cone_to_cone_direct),
    "x2": ("x0xd Community Relay Auto-Promotion + Hard <-> Hard 1280B MTU", run_x2_auto_promote_and_hard_to_hard),
    "x3": ("x0xd Live Relay -> Direct (0x50C6) -> Standby Failover (0x50C7)", run_x3_relay_to_direct_and_failover),
    "x4": ("x0xd IPv4-Only <-> IPv6-Only Dual-Stack MASQUE Bridge", run_x4_v4_only_to_v6_only_bridge),
}


def main() -> int:
    parser = argparse.ArgumentParser(description="x0x Phase 4 Linux netns daemon NAT-matrix runner")
    parser.add_argument("--binary", type=Path, required=True, help="Path to compiled x0xd binary")
    parser.add_argument("--scenarios", default="all", help="Comma-separated x1..x4 or 'all'")
    parser.add_argument(
        "--artifacts-dir",
        type=Path,
        default=Path("/tmp/x0x-nat-matrix-artifacts"),
        help="Directory for daemon logs and diagnostics",
    )
    parser.add_argument("--json-report", type=Path, default=None, help="Optional JSON report path")
    args = parser.parse_args()

    if sys.platform != "linux":
        print("ERROR: x0x NAT-matrix harness requires Linux network namespaces", file=sys.stderr)
        return 2
    if not args.binary.is_file():
        print(f"ERROR: x0xd binary not found at {args.binary}", file=sys.stderr)
        return 2

    if args.scenarios.strip().lower() == "all":
        selected = list(SCENARIOS.keys())
    else:
        selected = [s.strip().lower() for s in args.scenarios.split(",") if s.strip()]
        unknown = [s for s in selected if s not in SCENARIOS]
        if unknown:
            print(f"ERROR: unknown scenarios: {unknown} (valid: {list(SCENARIOS.keys())})", file=sys.stderr)
            return 2

    kernel = run_cmd(["uname", "-r"]).stdout.strip()
    print(f"=== x0x Phase 4 Daemon NAT Matrix (kernel={kernel}, scenarios={selected}) ===", flush=True)

    results: list[dict[str, Any]] = []
    any_failed = False

    for key in selected:
        title, fn = SCENARIOS[key]
        t0 = time.monotonic()
        print(f"\n[{key.upper()}] {title} ...", flush=True)
        try:
            detail = fn(args.binary, args.artifacts_dir)
            elapsed = round(time.monotonic() - t0, 2)
            print(f"[{key.upper()}] PASS ({elapsed}s): {json.dumps(detail)}", flush=True)
            results.append({"scenario": key, "title": title, "status": "PASS", "elapsed_s": elapsed, "detail": detail})
        except InfraError as exc:
            elapsed = round(time.monotonic() - t0, 2)
            any_failed = True
            print(f"[{key.upper()}] INFRA_ERROR ({elapsed}s): {exc}", file=sys.stderr, flush=True)
            results.append({"scenario": key, "title": title, "status": "INFRA_ERROR", "elapsed_s": elapsed, "error": str(exc)})
        except Exception as exc:
            elapsed = round(time.monotonic() - t0, 2)
            any_failed = True
            print(f"[{key.upper()}] FAIL ({elapsed}s): {exc}", file=sys.stderr, flush=True)
            results.append({"scenario": key, "title": title, "status": "FAIL", "elapsed_s": elapsed, "error": str(exc)})

    report = {
        "kernel": kernel,
        "passed": sum(1 for r in results if r["status"] == "PASS"),
        "failed": sum(1 for r in results if r["status"] != "PASS"),
        "total": len(results),
        "results": results,
    }
    if args.json_report:
        args.json_report.parent.mkdir(parents=True, exist_ok=True)
        args.json_report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(f"\n=== SUMMARY: {report['passed']}/{report['total']} PASSED ===", flush=True)
    return 1 if any_failed else 0


if __name__ == "__main__":
    sys.exit(main())
