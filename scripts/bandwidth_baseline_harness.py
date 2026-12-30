#!/usr/bin/env python3
"""A0 idle-bandwidth baseline harness for x0xd.

Starts N isolated loopback x0xd instances (Full seeds, auto-promoting home nodes,
and Leaf nodes), waits a configurable warm-up period, samples /diagnostics/gossip
and /status at fixed intervals, diffs cumulative counters via
scripts/bandwidth_baseline_analyze.py, and writes one consolidated JSON report.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
sys.path.insert(0, str(SCRIPT_DIR))

import bandwidth_baseline_analyze as analyzer  # noqa: E402
import gossip_diagnostics_pages as pages  # noqa: E402

NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

# Diagnostics fields added after v0.62.1 (mirrors soak063.py's compat list).
V062_TOLERATED_MISSING_DIAG_FIELDS: tuple[str, ...] = (
    "dm_bus_payload_kinds",
    "outbound_by_topic_named",
    "subscribed_topics",
    "leaf_egress",
    "identity_authority",
    "egress_budget.auto_promoted_budget",
    "participation.auto_promoted",
    "participation.auto_promote_public",
    "participation.auto_promote_blocked_reason",
    "participation.reason",
)


def _is_v062_or_older(version: Any) -> bool:
    if not isinstance(version, str) or not version.strip():
        return False
    parts = version.strip().lstrip("v").split(".")
    if len(parts) < 2:
        return False
    try:
        major = int(parts[0])
        minor = int(parts[1].split("-", 1)[0])
    except ValueError:
        return False
    return (major, minor) <= (0, 62)


def alloc_port(kind: int) -> int:
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def http_get_json(
    base: str,
    path: str,
    *,
    token: str | None = None,
    timeout: float = 10.0,
) -> tuple[int, Any]:
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(f"{base}{path}", headers=headers, method="GET")
    try:
        with NO_PROXY_OPENER.open(req, timeout=timeout) as resp:
            raw = resp.read()
            status = int(resp.status)
    except urllib.error.HTTPError as err:
        raw = err.read()
        status = int(err.code)
    try:
        body = json.loads(raw) if raw else None
    except ValueError:
        body = raw.decode(errors="replace")
    return status, body


class LocalDaemon:
    def __init__(
        self,
        name: str,
        role: str,
        api_port: int,
        quic_port: int,
        root_dir: Path,
        binary: Path,
        log_level: str,
        auto_promote_interval_secs: int,
    ) -> None:
        self.name = name
        self.role = role
        self.api_port = api_port
        self.quic_port = quic_port
        self.base = f"http://127.0.0.1:{api_port}"
        self.dir = root_dir / name
        self.data_dir = self.dir / "data"
        self.config_path = self.dir / "config.toml"
        self.log_path = self.dir / "daemon.log"
        self.binary = binary
        self.log_level = log_level
        self.auto_promote_interval_secs = auto_promote_interval_secs
        self.proc: subprocess.Popen[bytes] | None = None
        self._token: str | None = None

    def write_config(self, bootstrap_quic_ports: list[int]) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        peers = ", ".join(f'"127.0.0.1:{p}"' for p in bootstrap_quic_ports)
        relay = "true" if self.role == "seed_full" else "false"
        auto_promote = "true" if self.role == "auto_promote" else "false"
        self.config_path.write_text(
            f'instance_name = "{self.name}"\n'
            'network_id = "x0x.a0.baseline"\n'
            f'data_dir = "{self.data_dir}"\n'
            f'identity_dir = "{self.data_dir}"\n'
            f'api_address = "127.0.0.1:{self.api_port}"\n'
            f'bind_address = "127.0.0.1:{self.quic_port}"\n'
            f'log_level = "{self.log_level}"\n'
            "mdns_enabled = false\n"
            "port_mapping_enabled = false\n"
            f"bootstrap_peers = [{peers}]\n"
            "\n"
            "[gossip]\n"
            f"relay = {relay}\n"
            "\n"
            "[network]\n"
            f"auto_promote_public = {auto_promote}\n"
            "\n"
            "[update]\n"
            "enabled = false\n",
            encoding="utf-8",
        )

    def start_argv(self) -> list[str]:
        return [
            str(self.binary),
            "--config",
            str(self.config_path),
            "--no-hard-coded-bootstrap",
            "--skip-update-check",
            "--no-port-mapping",
        ]

    def start(self) -> None:
        env = os.environ.copy()
        env["NO_PROXY"] = "127.0.0.1,localhost"
        if self.role == "auto_promote":
            env["X0X_TEST_AUTO_PROMOTE_LOOPBACK"] = "1"
            env["X0X_TEST_AUTO_PROMOTE_INTERVAL_SECS"] = str(
                self.auto_promote_interval_secs
            )
        with self.log_path.open("ab") as log_file:
            self.proc = subprocess.Popen(
                self.start_argv(),
                stdout=log_file,
                stderr=subprocess.STDOUT,
                cwd=str(self.dir),
                env=env,
            )

    def wait_ready(self, timeout: float = 60.0) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.proc is None or self.proc.poll() is not None:
                rc = None if self.proc is None else self.proc.returncode
                raise RuntimeError(
                    f"{self.name}: x0xd exited early with rc={rc} (log: {self.log_path})"
                )
            try:
                status, _ = http_get_json(self.base, "/health", timeout=2.0)
                if status == 200:
                    break
            except OSError:
                pass
            time.sleep(0.25)
        else:
            raise RuntimeError(f"{self.name}: /health did not respond within {timeout}s")

        token_file = self.data_dir / "api-token"
        while time.monotonic() < deadline:
            if token_file.exists() and token_file.stat().st_size > 0:
                self._token = token_file.read_text(encoding="utf-8").strip()
                return
            time.sleep(0.2)
        raise RuntimeError(f"{self.name}: api-token not created within {timeout}s")

    def sample(self) -> dict[str, Any]:
        def fetch_gossip(path: str) -> dict[str, Any]:
            code, body = http_get_json(self.base, path, token=self._token, timeout=15.0)
            if code != 200 or not isinstance(body, dict):
                raise RuntimeError(f"{self.name}: /diagnostics/gossip failed ({code})")
            return body

        gossip = pages.fetch_all(fetch_gossip, require=analyzer.TOPIC_COLLECTIONS)
        s_code, status = http_get_json(
            self.base, "/status", token=self._token, timeout=15.0
        )
        if s_code != 200 or not isinstance(status, dict):
            raise RuntimeError(f"{self.name}: /status failed ({s_code})")
        return {
            "monotonic": time.monotonic(),
            "epoch": time.time(),
            "gossip": gossip,
            "status": status,
        }

    def stop(self, grace: float = 8.0) -> None:
        if self.proc is None:
            return
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout=grace)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5.0)
        self.proc = None


def resolve_binary(explicit: Path | None) -> Path:
    if explicit is not None:
        if not explicit.is_file():
            raise FileNotFoundError(f"x0xd binary not found at {explicit}")
        return explicit.resolve()
    env_bin = os.environ.get("X0XD_TEST_BINARY")
    if env_bin:
        candidate = Path(env_bin)
        if candidate.is_file():
            return candidate.resolve()
    target_roots: list[Path] = []
    cargo_target = os.environ.get("CARGO_TARGET_DIR")
    if cargo_target:
        target_roots.append(Path(cargo_target))
    target_roots.append(REPO_ROOT / "target")
    try:
        meta = subprocess.check_output(
            ["cargo", "metadata", "--format-version", "1", "--no-deps"],
            cwd=str(REPO_ROOT),
            stderr=subprocess.DEVNULL,
            text=True,
        )
        meta_dir = json.loads(meta).get("target_directory")
        if meta_dir:
            target_roots.append(Path(meta_dir))
    except (OSError, subprocess.SubprocessError, ValueError):
        pass
    seen: set[Path] = set()
    for root in target_roots:
        resolved_root = root.resolve()
        if resolved_root in seen:
            continue
        seen.add(resolved_root)
        for profile in ("release", "debug"):
            candidate = resolved_root / profile / "x0xd"
            if candidate.is_file():
                return candidate.resolve()
    which = shutil.which("x0xd")
    if which:
        return Path(which).resolve()
    raise FileNotFoundError(
        "could not locate x0xd binary; pass --binary or build target/release/x0xd"
    )


def build_cluster(
    *,
    total_nodes: int,
    seed_count: int,
    auto_promote_count: int,
    root_dir: Path,
    binary: Path,
    log_level: str,
    auto_promote_interval_secs: int,
) -> list[LocalDaemon]:
    if seed_count < 1:
        raise ValueError("--seeds must be >= 1")
    if auto_promote_count < 0:
        raise ValueError("--auto-promote must be >= 0")
    if seed_count + auto_promote_count >= total_nodes:
        raise ValueError("--nodes must exceed --seeds + --auto-promote so Leaf nodes exist")

    leaf_count = total_nodes - seed_count - auto_promote_count
    specs: list[tuple[str, str]] = []
    for i in range(seed_count):
        specs.append((f"seed-{i}", "seed_full"))
    for i in range(auto_promote_count):
        specs.append((f"autopromote-{i}", "auto_promote"))
    for i in range(leaf_count):
        specs.append((f"leaf-{i}", "leaf"))

    daemons: list[LocalDaemon] = []
    for name, role in specs:
        daemons.append(
            LocalDaemon(
                name=name,
                role=role,
                api_port=alloc_port(socket.SOCK_STREAM),
                quic_port=alloc_port(socket.SOCK_DGRAM),
                root_dir=root_dir,
                binary=binary,
                log_level=log_level,
                auto_promote_interval_secs=auto_promote_interval_secs,
            )
        )

    seed_ports = [d.quic_port for d in daemons if d.role == "seed_full"]
    for idx, daemon in enumerate(daemons):
        if daemon.role == "seed_full":
            bootstrap = seed_ports[:idx]
        else:
            bootstrap = seed_ports
        daemon.write_config(bootstrap)
    return daemons


def summarize_role(node_reports: list[dict[str, Any]]) -> dict[str, Any]:
    if not node_reports:
        return {}
    up_rates = [r["upload_cap"]["total_bytes_per_sec"] for r in node_reports]
    fwd_rates = [
        r["forwarded_vs_local"]["upload_cap_forwarded_bytes_per_sec"]
        for r in node_reports
    ]
    local_rates = [
        r["forwarded_vs_local"]["upload_cap_local_bytes_per_sec"]
        for r in node_reports
    ]
    dup_ratios = [
        r["duplicates"]["duplicates_per_unique_message"] for r in node_reports
    ]
    status_up = [
        r["status_bandwidth"]["sent_bytes_per_sec"].get("total", 0.0)
        for r in node_reports
        if "status_bandwidth" in r
    ]
    status_down = [
        r["status_bandwidth"]["received_bytes_per_sec"].get("total", 0.0)
        for r in node_reports
        if "status_bandwidth" in r
    ]
    return {
        "node_count": len(node_reports),
        "upload_cap_bytes_per_sec_mean": statistics.fmean(up_rates),
        "upload_cap_bytes_per_sec_max": max(up_rates),
        "forwarded_bytes_per_sec_mean": statistics.fmean(fwd_rates),
        "local_bytes_per_sec_mean": statistics.fmean(local_rates),
        "duplicates_per_unique_mean": statistics.fmean(dup_ratios),
        "status_sent_bytes_per_sec_mean": (
            statistics.fmean(status_up) if status_up else 0.0
        ),
        "status_received_bytes_per_sec_mean": (
            statistics.fmean(status_down) if status_down else 0.0
        ),
    }


def wait_for_mesh_and_promotion(
    daemons: list[LocalDaemon],
    warmup_secs: float,
    *,
    require_auto_promote: bool,
    promote_timeout_secs: float = 45.0,
    poll_interval_secs: float = 1.0,
) -> None:
    if warmup_secs > 0:
        deadline = time.monotonic() + warmup_secs
        while time.monotonic() < deadline:
            remaining = deadline - time.monotonic()
            time.sleep(min(2.0, max(0.05, remaining)))

    if not require_auto_promote:
        return

    auto_daemons = [d for d in daemons if d.role == "auto_promote"]
    if not auto_daemons:
        return

    extra_deadline = time.monotonic() + max(promote_timeout_secs, 0.0)
    last_states: dict[str, dict[str, Any]] = {}
    while True:
        unpromoted: list[str] = []
        for d in auto_daemons:
            snap = d.sample()
            part = snap["gossip"].get("participation", {})
            last_states[d.name] = {
                "mode": part.get("mode"),
                "reason": part.get("reason"),
                "auto_promoted": part.get("auto_promoted"),
            }
            if (
                part.get("auto_promoted") is not True
                or part.get("mode") != "leaf"
                or part.get("reason") != "auto_promoted_relay"
            ):
                unpromoted.append(d.name)
        if not unpromoted:
            return
        if time.monotonic() >= extra_deadline:
            details = ", ".join(
                f"{name}={last_states.get(name)}" for name in unpromoted
            )
            raise RuntimeError(
                f"auto_promote node(s) did not reach auto_promoted/leaf "
                f"(reason='auto_promoted_relay') within "
                f"{promote_timeout_secs:.1f}s: {details}"
            )
        time.sleep(min(poll_interval_secs, max(0.01, extra_deadline - time.monotonic())))


def validate_harness_report(
    report: dict[str, Any],
    *,
    require_auto_promote: bool | None = None,
) -> list[str]:
    errors: list[str] = []
    nodes = report.get("nodes")
    if not isinstance(nodes, dict) or not nodes:
        return ["report contains no nodes"]

    if require_auto_promote is None:
        cfg = report.get("config")
        if isinstance(cfg, dict) and cfg.get("auto_promote") is not None:
            require_auto_promote = int(cfg["auto_promote"]) > 0
        else:
            require_auto_promote = True

    cluster_upload_bytes = 0
    cluster_topic_msgs = 0
    cluster_status_sent = 0
    cluster_status_recv = 0
    saw_status_bandwidth = False

    role_counts: dict[str, int] = {}
    for name, entry in sorted(nodes.items()):
        role = entry.get("role")
        role_counts[role] = role_counts.get(role, 0) + 1
        summary = entry.get("summary", {})
        part = summary.get("participation", {})
        mode_end = part.get("mode_end")
        reason_end = part.get("reason_end")
        auto_promoted_end = part.get("auto_promoted_end")

        uptime_start = summary.get("uptime_start_secs", 0)
        uptime_end = summary.get("uptime_end_secs", 0)
        if uptime_end <= uptime_start:
            errors.append(
                f"{name}: uptime did not advance ({uptime_start} -> {uptime_end})"
            )

        if role == "seed_full":
            if mode_end != "full":
                errors.append(f"{name}: expected seed_full mode 'full', got {mode_end!r}")
        elif role == "auto_promote":
            if (
                mode_end != "leaf"
                or reason_end != "auto_promoted_relay"
                or auto_promoted_end is not True
            ):
                errors.append(
                    f"{name}: expected auto_promote mode='leaf', "
                    f"reason='auto_promoted_relay', and auto_promoted=True, "
                    f"got mode={mode_end!r}, reason={reason_end!r}, "
                    f"auto_promoted={auto_promoted_end!r}"
                )
        elif role == "leaf":
            ver = entry.get("version")
            tolerate_missing_d5 = _is_v062_or_older(ver) or (
                not require_auto_promote and not ver
            )
            reason_bad = (
                reason_end is not None and reason_end != "default_leaf"
                if (
                    tolerate_missing_d5
                    and "participation.reason" in V062_TOLERATED_MISSING_DIAG_FIELDS
                )
                else reason_end != "default_leaf"
            )
            auto_promoted_bad = (
                auto_promoted_end is True
                if (
                    tolerate_missing_d5
                    and "participation.auto_promoted"
                    in V062_TOLERATED_MISSING_DIAG_FIELDS
                )
                else auto_promoted_end is not False
            )
            if mode_end != "leaf" or reason_bad or auto_promoted_bad:
                errors.append(
                    f"{name}: expected leaf mode='leaf', reason='default_leaf', "
                    f"and auto_promoted=False, got mode={mode_end!r}, "
                    f"reason={reason_end!r}, auto_promoted={auto_promoted_end!r}"
                )
        else:
            errors.append(f"{name}: unknown role {role!r}")

        node_upload_bytes = int(summary.get("upload_cap", {}).get("total_bytes", 0))
        node_topic_msgs = sum(
            int(row.get("total_msgs", 0)) for row in summary.get("per_topic", [])
        )
        cluster_upload_bytes += node_upload_bytes
        cluster_topic_msgs += node_topic_msgs

        sb = summary.get("status_bandwidth")
        node_status_moved = False
        if isinstance(sb, dict):
            saw_status_bandwidth = True
            sent = int(sb.get("sent_bytes", {}).get("total", 0))
            recv = int(sb.get("received_bytes", {}).get("total", 0))
            cluster_status_sent += sent
            cluster_status_recv += recv
            node_status_moved = sent > 0 or recv > 0

        if role in ("seed_full", "auto_promote") and not (
            node_upload_bytes > 0 or node_topic_msgs > 0 or node_status_moved
        ):
            errors.append(f"{name}: no traffic counters moved during window")

    required_roles = (
        ("seed_full", "auto_promote", "leaf")
        if require_auto_promote
        else ("seed_full", "leaf")
    )
    for required_role in required_roles:
        if role_counts.get(required_role, 0) < 1:
            errors.append(f"missing required role in report: {required_role}")

    if cluster_upload_bytes <= 0:
        errors.append("cluster upload_cap.total_bytes did not move (0)")
    if cluster_topic_msgs <= 0:
        errors.append("cluster per_topic outbound messages did not move (0)")
    if saw_status_bandwidth and (cluster_status_sent <= 0 or cluster_status_recv <= 0):
        errors.append(
            f"cluster status_bandwidth did not move (sent={cluster_status_sent}, recv={cluster_status_recv})"
        )

    return errors


def run_harness(args: argparse.Namespace) -> dict[str, Any]:
    binary = resolve_binary(args.binary)
    auto_promote_interval = 1 if args.warmup_secs < 960 else 30

    temp_ctx = None
    if args.work_dir is not None:
        root_dir = args.work_dir.resolve()
        root_dir.mkdir(parents=True, exist_ok=True)
    else:
        temp_ctx = tempfile.TemporaryDirectory(prefix="x0x-a0-baseline-")
        root_dir = Path(temp_ctx.name)

    daemons: list[LocalDaemon] = []
    try:
        daemons = build_cluster(
            total_nodes=args.nodes,
            seed_count=args.seeds,
            auto_promote_count=args.auto_promote,
            root_dir=root_dir,
            binary=binary,
            log_level=args.log_level,
            auto_promote_interval_secs=auto_promote_interval,
        )
        for daemon in daemons:
            daemon.start()
            if daemon.role == "seed_full":
                daemon.wait_ready(timeout=args.startup_timeout_secs)
        for daemon in daemons:
            if daemon.role != "seed_full":
                daemon.wait_ready(timeout=args.startup_timeout_secs)

        wait_for_mesh_and_promotion(
            daemons,
            args.warmup_secs,
            require_auto_promote=(args.auto_promote > 0),
        )

        sample_count = max(2, int(args.window_secs // args.sample_interval_secs) + 1)
        samples_by_node: dict[str, list[dict[str, Any]]] = {d.name: [] for d in daemons}
        for idx in range(sample_count):
            if idx > 0:
                time.sleep(args.sample_interval_secs)
            for daemon in daemons:
                samples_by_node[daemon.name].append(daemon.sample())

        nodes_out: dict[str, Any] = {}
        by_role: dict[str, list[dict[str, Any]]] = {}
        for daemon in daemons:
            series = samples_by_node[daemon.name]
            first, last = series[0], series[-1]
            dt_total = max(last["monotonic"] - first["monotonic"], 0.001)
            overall = analyzer.analyze_window(
                first["gossip"],
                last["gossip"],
                dt_override=dt_total,
                status_before=first["status"],
                status_after=last["status"],
            )
            intervals: list[dict[str, Any]] = []
            for a, b in zip(series, series[1:]):
                dt_step = max(b["monotonic"] - a["monotonic"], 0.001)
                intervals.append(
                    analyzer.analyze_window(
                        a["gossip"],
                        b["gossip"],
                        dt_override=dt_step,
                        status_before=a["status"],
                        status_after=b["status"],
                    )
                )
            nodes_out[daemon.name] = {
                "role": daemon.role,
                "agent_id": last["status"].get("agent_id"),
                "version": last["status"].get("version"),
                "summary": overall,
                "intervals": intervals,
            }
            by_role.setdefault(daemon.role, []).append(overall)

        role_summaries = {
            role: summarize_role(reports) for role, reports in sorted(by_role.items())
        }
        return {
            "schema_version": 1,
            "harness": "a0_idle_bandwidth_baseline",
            "config": {
                "nodes": args.nodes,
                "seeds": args.seeds,
                "auto_promote": args.auto_promote,
                "leaf": args.nodes - args.seeds - args.auto_promote,
                "warmup_secs": args.warmup_secs,
                "window_secs": args.window_secs,
                "sample_interval_secs": args.sample_interval_secs,
                "smoke": bool(args.smoke),
                "binary": str(binary),
            },
            "role_summary": role_summaries,
            "nodes": nodes_out,
        }
    finally:
        for daemon in reversed(daemons):
            daemon.stop()
        if temp_ctx is not None:
            temp_ctx.cleanup()


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--smoke",
        action="store_true",
        help="short CI smoke preset (4 nodes, 15s warm-up, 20s window, 10s interval)",
    )
    parser.add_argument("--nodes", type=int, default=None, help="total local x0xd nodes (default: 20, smoke: 4)")
    parser.add_argument("--seeds", type=int, default=None, help="static Full seed nodes (default: 2, smoke: 1)")
    parser.add_argument(
        "--auto-promote",
        type=int,
        default=None,
        help="auto-promoting nodes (default: 2, smoke: 1)",
    )
    parser.add_argument(
        "--warmup-secs",
        type=float,
        default=None,
        help="warm-up seconds before sampling (default: 600, smoke: 15)",
    )
    parser.add_argument(
        "--window-secs",
        type=float,
        default=None,
        help="total sampling window seconds (default: 1800, smoke: 20)",
    )
    parser.add_argument(
        "--sample-interval-secs",
        type=float,
        default=None,
        help="interval between snapshots in seconds (default: 300, smoke: 10)",
    )
    parser.add_argument(
        "--startup-timeout-secs",
        type=float,
        default=60.0,
        help="per-daemon /health readiness timeout",
    )
    parser.add_argument(
        "--binary",
        type=Path,
        default=None,
        help="path to x0xd binary (default: X0XD_TEST_BINARY or target/{release,debug}/x0xd)",
    )
    parser.add_argument(
        "--work-dir",
        type=Path,
        default=None,
        help="optional persistent working directory (default: temporary directory cleaned on exit)",
    )
    parser.add_argument("--log-level", default="warn", help="x0xd log level (default: warn)")
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="write JSON report to file instead of stdout",
    )
    args = parser.parse_args(argv)

    if args.smoke:
        args.nodes = 4 if args.nodes is None else args.nodes
        args.seeds = 1 if args.seeds is None else args.seeds
        args.auto_promote = 1 if args.auto_promote is None else args.auto_promote
        args.warmup_secs = 15.0 if args.warmup_secs is None else args.warmup_secs
        args.window_secs = 20.0 if args.window_secs is None else args.window_secs
        args.sample_interval_secs = (
            10.0 if args.sample_interval_secs is None else args.sample_interval_secs
        )
    else:
        args.nodes = 20 if args.nodes is None else args.nodes
        args.seeds = 2 if args.seeds is None else args.seeds
        args.auto_promote = 2 if args.auto_promote is None else args.auto_promote
        args.warmup_secs = 600.0 if args.warmup_secs is None else args.warmup_secs
        args.window_secs = 1800.0 if args.window_secs is None else args.window_secs
        args.sample_interval_secs = (
            300.0 if args.sample_interval_secs is None else args.sample_interval_secs
        )
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        report = run_harness(args)
    except RuntimeError as exc:
        sys.stderr.write(f"a0 baseline harness failed: {exc}\n")
        return 1
    errors = validate_harness_report(
        report,
        require_auto_promote=(args.auto_promote > 0),
    )
    encoded = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(encoded, encoding="utf-8")
    else:
        sys.stdout.write(encoded)
    if errors:
        for err in errors:
            sys.stderr.write(f"a0 baseline validation failed: {err}\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
