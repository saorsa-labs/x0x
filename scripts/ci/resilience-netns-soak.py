#!/usr/bin/env python3
"""x0x Multi-Netns Resilience Soak Orchestrator (R0b, R2, R6).

Executes isolated Linux network-namespace resilience soaks against real ``x0xd``
binaries on studio1 ``x0x-ci3`` (requires root / ``ip netns``, ``nft``, ``tc``).
Reuses ``X0xNetnsLab`` and helpers from ``scripts/ci/nat-matrix-x0x.py`` via
``importlib``.

Scenarios (``--scenario`` or positional subcommand):
  - ``r0b``: v0.62.1 calibration (45 min: 15m R1-lite + 15m R4 partition + 15m R5a netem),
             writes ``baseline-0621.json``.
  - ``r2``:  Relay lifecycle (2 h: Cycle A x12 migration/failover, Cycle B x6 rel1 kill/blackhole,
             Cycle C x6 PeerRelay 0x11; Stage 4 re-migration gated on ant-quic >= 0.37.4).
  - ``r6``:  Combined chaos endurance (default 1 h warm-up + 6 x 2 h chaos cycles = 13 h,
             16 nodes across 22 netns, every 3rd cycle asymmetric partition, silent PMTU blackhole,
             rolling SIGKILL/SIGTERM churn + ephemerals, trailing-4h anon RSS slope grading).
"""

from __future__ import annotations

import argparse
import base64
import csv
import datetime as dt
import gzip
import hashlib
import importlib.util
import ipaddress
import json
import math
import os
import re
import shutil
import signal
import statistics
import subprocess
import sys
import textwrap
import threading
import time
import tomllib
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


def load_nat_matrix_module(path: Path | None = None) -> Any:
    """Import scripts/ci/nat-matrix-x0x.py (hyphenated filename) via importlib."""
    target = path or (Path(__file__).resolve().parent / "nat-matrix-x0x.py")
    spec = importlib.util.spec_from_file_location("nat_matrix_x0x", target)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"failed to load nat-matrix-x0x.py from {target}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


NAT = load_nat_matrix_module()
InfraError = NAT.InfraError
AssertionFailure = NAT.AssertionFailure

DEFAULT_DATA_ROOT = Path("/var/tmp/x0x-resilience")
DEFAULT_CARGO_LOCK = Path(__file__).resolve().parents[2] / "Cargo.lock"
DEFAULT_LOG_CAP_BYTES = 5 * 1024 * 1024 * 1024  # 5 GiB
LOG_ROTATE_INTERVAL_SECS = 3600.0
STAGE4_MIN_ANT_QUIC: tuple[int, int, int] = (0, 37, 4)
STAGE4_SKIP_REASON = (
    "ant-quic < 0.37.4, relay->direct re-arm after 0x50C7 rollback not implemented (ant-quic issue)"
)
NETWORK_ID_PREFIX = "x0x.resilience."

LAB_V4_NETS = (
    ipaddress.ip_network("198.52.0.0/16"),
    ipaddress.ip_network("10.10.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("255.255.255.255/32"),
)
LAB_V6_NETS = (
    ipaddress.ip_network("3fff:100::/32"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
)
FORBIDDEN_EXTERNAL_IPS = frozenset({"65.21.157.229", "116.203.101.172", "155.4.82.77"})

PANIC_RE = re.compile(
    r"(panicked at|RUST_BACKTRACE|stack backtrace:|fatal runtime error|SIGSEGV|SIGABRT)",
    re.IGNORECASE,
)
SQLITE_ERR_RE = re.compile(
    r"(SQLITE_BUSY|SQLITE_CORRUPT|database disk image is malformed|sqlite.*corrupt)",
    re.IGNORECASE,
)
ERROR_LINE_RE = re.compile(r"(?:\bERROR\b|\"level\"\s*:\s*\"ERROR\")")
ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
ANT_QUIC_VER_RE = re.compile(r"ant-quic[/\s:=v]+(\d+\.\d+\.\d+)")


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_semver(version: str | None) -> tuple[int, int, int] | None:
    if not version:
        return None
    m = re.match(r"^\s*v?(\d+)\.(\d+)\.(\d+)", version)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def resolve_ant_quic_from_cargo_lock(cargo_lock: Path | None) -> str | None:
    """Resolve the exact ant-quic version depended on by package `x0x` in Cargo.lock."""
    if cargo_lock is None or not cargo_lock.is_file():
        return None
    try:
        data = tomllib.loads(cargo_lock.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return None
    packages = data.get("package", [])
    aq_versions = [
        str(p["version"]) for p in packages if p.get("name") == "ant-quic" and "version" in p
    ]
    x0x_pkg = next((p for p in packages if p.get("name") == "x0x"), None)
    if x0x_pkg is not None:
        for dep in x0x_pkg.get("dependencies", []):
            dep_s = str(dep).strip()
            if dep_s == "ant-quic" and len(aq_versions) == 1:
                return aq_versions[0]
            if dep_s.startswith("ant-quic "):
                parts = dep_s.split()
                if len(parts) >= 2:
                    return parts[1]
    if not aq_versions:
        return None
    return max(aq_versions, key=lambda v: parse_semver(v) or (0, 0, 0))


def detect_ant_quic_version(
    *,
    cargo_lock: Path | None = DEFAULT_CARGO_LOCK,
    binary: Path | None = None,
    diag: dict[str, Any] | None = None,
) -> tuple[str | None, str]:
    """Detect ant-quic version from Cargo.lock, diagnostics, or binary --version."""
    ver = resolve_ant_quic_from_cargo_lock(cargo_lock)
    if ver:
        return ver, f"cargo_lock:{cargo_lock}"
    if isinstance(diag, dict):
        for key in ("ant_quic_version", "transport_version"):
            val = diag.get(key)
            if isinstance(val, str) and parse_semver(val):
                return val.strip(), f"diagnostics:{key}"
    if binary is not None and binary.is_file():
        try:
            proc = subprocess.run(
                [str(binary), "--version"], text=True, capture_output=True, timeout=5.0, check=False
            )
            m = ANT_QUIC_VER_RE.search(proc.stdout + "\n" + proc.stderr)
            if m:
                return m.group(1), "binary_version"
        except (OSError, subprocess.SubprocessError):
            pass
    return None, "unknown"


def stage4_remigration_supported(version: str | None) -> tuple[bool, str]:
    """Return (supported, reason) for Cycle A Stage 4 (re-migrate after 0x50C7 rollback)."""
    parsed = parse_semver(version)
    if parsed is not None and parsed >= STAGE4_MIN_ANT_QUIC:
        return True, f"ant-quic {version} >= 0.37.4"
    return False, STAGE4_SKIP_REASON


def ols_slope_per_hour(points: list[tuple[float, float]]) -> float | None:
    """Compute OLS linear-regression slope in units/hour over (elapsed_s, value) pairs."""
    if len(points) < 2:
        return None
    xs = [t / 3600.0 for t, _ in points]
    ys = [v for _, v in points]
    x_mean = statistics.fmean(xs)
    y_mean = statistics.fmean(ys)
    denom = sum((x - x_mean) ** 2 for x in xs)
    if denom <= 1e-12:
        return None
    numer = sum((x - x_mean) * (y - y_mean) for x, y in zip(xs, ys))
    return numer / denom


def trailing_window_slope(
    points: list[tuple[float, float]], window_secs: float
) -> float | None:
    """Compute OLS slope/hour over points in [t_max - window_secs, t_max]."""
    if len(points) < 2:
        return None
    ordered = sorted(points, key=lambda pair: pair[0])
    cutoff = ordered[-1][0] - max(0.0, window_secs)
    subset = [(t, v) for t, v in ordered if t >= cutoff]
    if len(subset) < 2:
        subset = ordered
    return ols_slope_per_hour(subset)


def percentile(values: list[float], pct: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    rank = (pct / 100.0) * (len(ordered) - 1)
    lo = math.floor(rank)
    hi = math.ceil(rank)
    if lo == hi:
        return ordered[lo]
    return ordered[lo] + (rank - lo) * (ordered[hi] - ordered[lo])


def churn_gen_drift_pct(gen_baselines: list[float]) -> float | None:
    """Compute PLAN.md gen2_3 -> last_3 post-restart RSS drift (%)."""
    if len(gen_baselines) < 2:
        return None
    if len(gen_baselines) >= 4:
        early = statistics.median(gen_baselines[1:3])
        late = statistics.median(gen_baselines[-3:])
    else:
        early = gen_baselines[0]
        late = gen_baselines[-1]
    if early <= 0:
        return None
    return ((late - early) / early) * 100.0


def normalize_error_class(line: str) -> str:
    clean = ANSI_RE.sub("", line).strip()
    clean = re.sub(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?", "<TS>", clean)
    clean = re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}:\d+\b", "<ADDR>", clean)
    clean = re.sub(r"\b[0-9a-fA-F]{16,}\b", "<HEX>", clean)
    clean = re.sub(r"\b\d+(?:\.\d+)?(?:ms|us|ns|s|B|KiB|MiB)\b", "<DUR>", clean)
    clean = re.sub(r"\b\d+\b", "<N>", clean)
    return clean[:240]


def load_error_allowlist(path: Path | None) -> list[tuple[str, re.Pattern[str]]]:
    if path is None or not path.is_file():
        return []
    out: list[tuple[str, re.Pattern[str]]] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        pat_str = line.split("  #", 1)[0].strip()
        if pat_str:
            out.append((line, re.compile(pat_str)))
    return out


# ---------------------------------------------------------------------------
# Isolation Validation & Config Rendering
# ---------------------------------------------------------------------------


def _ip_in_lab(addr_str: str) -> bool:
    clean = addr_str.strip()
    if clean in ("default", "local", "broadcast", "multicast", "anycast", "unreachable"):
        return False
    try:
        if "/" in clean:
            net = ipaddress.ip_network(clean, strict=False)
            allowed = LAB_V4_NETS if net.version == 4 else LAB_V6_NETS
            return any(net.subnet_of(a) for a in allowed)
        ip = ipaddress.ip_address(clean)
        if str(ip) in FORBIDDEN_EXTERNAL_IPS:
            return False
        allowed = LAB_V4_NETS if ip.version == 4 else LAB_V6_NETS
        return any(ip in a for a in allowed)
    except ValueError:
        return False


def _validate_bootstrap_peer_addr(peer: str) -> None:
    s = peer.strip()
    host = ""
    if s.startswith("["):
        end = s.find("]")
        host = s[1:end] if end > 1 else ""
    else:
        host = s.rsplit(":", 1)[0] if ":" in s else s
    if not host or host in FORBIDDEN_EXTERNAL_IPS or not _ip_in_lab(host):
        raise ValueError(f"isolation violation: non-lab bootstrap peer {peer!r}")


def daemon_cli_args(binary: Path, config_path: Path) -> list[str]:
    """Return x0xd CLI args valid for both v0.62.1 and main (verified in src/bin/x0xd.rs)."""
    return [
        str(binary),
        "--config",
        str(config_path),
        "--no-hard-coded-bootstrap",
        "--skip-update-check",
        "--no-port-mapping",
    ]


def render_daemon_config(
    *,
    scenario: str,
    data_dir: Path,
    identity_dir: Path,
    bind_address: str,
    bootstrap_peers: list[str],
    relay_service_enabled: bool | None = None,
    gossip_relay: bool | None = None,
    peer_relay: dict[str, Any] | None = None,
    api_address: str = "127.0.0.1:12700",
) -> str:
    """Render an isolated x0xd config reusing nat-matrix-x0x.render_x0xd_config."""
    network_id = f"{NETWORK_ID_PREFIX}{scenario}"
    for peer in bootstrap_peers:
        _validate_bootstrap_peer_addr(peer)
    base = NAT.render_x0xd_config(
        data_dir=data_dir,
        identity_dir=identity_dir,
        bind_address=bind_address,
        network_id=network_id,
        bootstrap_peers=bootstrap_peers,
        relay_service_enabled=relay_service_enabled,
        api_address=api_address,
    )
    lines = base.splitlines()
    # Insert port_mapping_enabled = false at top-level before the first [section].
    first_sec = next((i for i, ln in enumerate(lines) if ln.startswith("[")), len(lines))
    if not any(ln.startswith("port_mapping_enabled") for ln in lines[:first_sec]):
        lines.insert(first_sec, "port_mapping_enabled = false")
    if gossip_relay is not None:
        lines.extend(["[gossip]", f"relay = {'true' if gossip_relay else 'false'}"])
    if peer_relay is not None:
        lines.append("[peer_relay]")
        for key, value in peer_relay.items():
            if isinstance(value, bool):
                lines.append(f"{key} = {'true' if value else 'false'}")
            elif isinstance(value, int):
                lines.append(f"{key} = {value}")
            elif isinstance(value, list):
                items = ", ".join(json.dumps(str(v)) for v in value)
                lines.append(f"{key} = [{items}]")
            else:
                lines.append(f"{key} = {json.dumps(value)}")
    return "\n".join(lines) + "\n"


def audit_namespace_isolation(
    ns_name: str,
    routes_v4: list[dict[str, Any]],
    routes_v6: list[dict[str, Any]],
    links: list[dict[str, Any]],
    *,
    is_wan_core: bool = False,
    host_ifindices: set[int] | None = None,
) -> list[str]:
    """Pure isolation checker for a lab namespace's routes and links."""
    violations: list[str] = []
    for family, rows in (("v4", routes_v4), ("v6", routes_v6)):
        for row in rows:
            dst = str(row.get("dst", "")).strip()
            gw = row.get("gateway")
            dev = str(row.get("dev", ""))
            if dev == "lo":
                continue
            if dst == "default":
                if is_wan_core:
                    violations.append(f"{ns_name}: WAN core has default {family} route ({row})")
                elif not gw or not _ip_in_lab(str(gw)):
                    violations.append(f"{ns_name}: default {family} route via non-lab gw ({row})")
                continue
            if dst and not _ip_in_lab(dst):
                violations.append(f"{ns_name}: non-lab {family} route dst={dst!r} ({row})")
            if gw and not _ip_in_lab(str(gw)):
                violations.append(f"{ns_name}: non-lab {family} route gateway={gw!r} ({row})")

    host_ids = host_ifindices or set()
    for link in links:
        ifname = str(link.get("ifname", ""))
        if ifname == "lo":
            continue
        link_netnsid = link.get("link_netnsid")
        peer_idx = link.get("link_index")
        if link_netnsid == 0 and (not host_ids or peer_idx in host_ids):
            violations.append(
                f"{ns_name}: interface {ifname} peers into host netns (link_netnsid=0, link_index={peer_idx})"
            )
    return violations


def verify_lab_isolation(
    namespaces: list[str], *, wan_core_namespaces: set[str] | None = None
) -> None:
    """Run live pre-flight isolation checks across every lab namespace; raise InfraError on leak."""
    wan_cores = wan_core_namespaces or set()
    host_links_raw = NAT.run_cmd(["ip", "-j", "link", "show"]).stdout
    host_ifindices = {
        int(row["ifindex"]) for row in json.loads(host_links_raw or "[]") if "ifindex" in row
    }
    violations: list[str] = []
    for ns_name in namespaces:
        v4 = json.loads(NAT.netns_exec(ns_name, ["ip", "-4", "-j", "route", "show", "table", "all"]).stdout or "[]")
        v6 = json.loads(NAT.netns_exec(ns_name, ["ip", "-6", "-j", "route", "show", "table", "all"]).stdout or "[]")
        links = json.loads(NAT.netns_exec(ns_name, ["ip", "-j", "link", "show"]).stdout or "[]")
        violations.extend(
            audit_namespace_isolation(
                ns_name,
                v4,
                v6,
                links,
                is_wan_core=(ns_name in wan_cores),
                host_ifindices=host_ifindices,
            )
        )
    if violations:
        raise InfraError("isolation pre-flight FAILED:\n  - " + "\n  - ".join(violations))


# ---------------------------------------------------------------------------
# Schedule Builder (--dry-run & Execution)
# ---------------------------------------------------------------------------


def build_schedule(
    scenario: str,
    *,
    duration_scale: float = 1.0,
    warmup_secs: float = 3600.0,
    cycles: int = 6,
    nodes: int = 16,
    ant_quic_version: str | None = None,
) -> dict[str, Any]:
    """Construct the deterministic timed schedule for r0b, r2, or r6."""
    if duration_scale <= 0.0:
        raise ValueError(f"duration_scale must be > 0, got {duration_scale}")
    if scenario not in ("r0b", "r2", "r6"):
        raise ValueError(f"unsupported scenario: {scenario!r}")

    stage4_ok, stage4_reason = stage4_remigration_supported(ant_quic_version)
    windows: list[dict[str, Any]] = []
    cursor = 0.0

    def add_win(name: str, kind: str, base_secs: float, *, cycle: int = 0, params: dict[str, Any] | None = None) -> None:
        nonlocal cursor
        dur = round(base_secs * duration_scale, 3)
        windows.append(
            {
                "index": len(windows),
                "name": name,
                "kind": kind,
                "cycle": cycle,
                "start_s": round(cursor, 3),
                "end_s": round(cursor + dur, 3),
                "duration_s": dur,
                "params": params or {},
            }
        )
        cursor += dur

    if scenario == "r0b":
        add_win("r1_lite_steady", "r1_lite", 900.0, params={"dm_interval_s": 5.0, "nat_modes": ["port_restricted", "random_edm"]})
        add_win("r4_partition_1", "r4_partition", 450.0, cycle=1, params={"cut_mode": "symmetric", "cut_s": round(300.0 * duration_scale, 3), "heal_s": round(150.0 * duration_scale, 3)})
        add_win("r4_partition_2", "r4_partition", 450.0, cycle=2, params={"cut_mode": "symmetric", "cut_s": round(300.0 * duration_scale, 3), "heal_s": round(150.0 * duration_scale, 3)})
        add_win(
            "r5a_netem",
            "r5a_netem",
            900.0,
            params={"delay_ms": 80, "jitter_ms": 25, "loss_pct": 2.0, "loss_corr_pct": 25.0, "reorder_pct": 5.0, "reorder_corr_pct": 50.0},
        )
        effective_nodes = 8
        effective_cycles = 2
        effective_warmup = 0.0
    elif scenario == "r2":
        for i in range(1, 13):
            add_win(
                f"cycle_a_{i:02d}",
                "r2_cycle_a",
                360.0,
                cycle=i,
                params={
                    "stage4_enabled": stage4_ok,
                    "stage4_reason": stage4_reason,
                },
            )
        for i in range(1, 7):
            fault_mode = "sigkill" if (i % 2 == 1) else "nft_blackhole"
            add_win(f"cycle_b_{i:02d}", "r2_cycle_b", 240.0, cycle=i, params={"fault_mode": fault_mode, "target": "rel1", "failover_target": "rel2"})
        for i in range(1, 7):
            add_win(f"cycle_c_{i:02d}", "r2_cycle_c", 240.0, cycle=i, params={"masque_enabled": False, "peer_relay_stream": "0x11"})
        effective_nodes = 7
        effective_cycles = 24
        effective_warmup = 0.0
    else:  # r6
        if cycles < 1:
            raise ValueError(f"r6 --cycles must be >= 1, got {cycles}")
        if nodes < 6:
            raise ValueError(f"r6 --nodes must be >= 6, got {nodes}")
        effective_nodes = nodes
        effective_cycles = cycles
        effective_warmup = round(warmup_secs * duration_scale, 3)
        add_win(
            "warmup",
            "r6_warmup",
            warmup_secs,
            cycle=0,
            params={"netem_delay_ms": 25, "netem_jitter_ms": 5, "netem_loss_pct": 0.5, "sets_anchor": "loaded_t60"},
        )
        for c in range(1, cycles + 1):
            cut_mode = "asymmetric_w2e" if (c % 3 == 0) else "symmetric"
            add_win(f"c{c:02d}_clean", "r6_clean", 900.0, cycle=c, params={"netem_delay_ms": 25, "netem_jitter_ms": 5, "netem_loss_pct": 0.5})
            add_win(
                f"c{c:02d}_relay_migration",
                "r6_relay_migration",
                900.0,
                cycle=c,
                params={"stage4_enabled": stage4_ok, "stage4_reason": stage4_reason},
            )
            add_win(
                f"c{c:02d}_rel1_sigkill",
                "r6_rel1_sigkill",
                900.0,
                cycle=c,
                params={"target": "rel1", "restart_after_s": round(600.0 * duration_scale, 3)},
            )
            add_win(
                f"c{c:02d}_partition",
                "r6_partition",
                900.0,
                cycle=c,
                params={"cut_mode": cut_mode, "cut_s": round(300.0 * duration_scale, 3), "heal_s": round(600.0 * duration_scale, 3)},
            )
            add_win(
                f"c{c:02d}_impaired_pmtu",
                "r6_impaired_pmtu",
                900.0,
                cycle=c,
                params={
                    "delay_ms": 100,
                    "jitter_ms": 30,
                    "loss_pct": 3.0,
                    "loss_corr_pct": 25.0,
                    "reorder_pct": 5.0,
                    "reorder_corr_pct": 50.0,
                    "bridge_mtu": 1280,
                    "drop_pmtu_icmp": True,
                },
            )
            add_win(
                f"c{c:02d}_rolling_churn",
                "r6_rolling_churn",
                1500.0,
                cycle=c,
                params={"sigkill_ratio": 0.5, "core_restarts": 1, "ephemeral_peers": 2},
            )
            add_win(f"c{c:02d}_quiet_tail", "r6_quiet_tail", 1200.0, cycle=c, params={"clean_smaps_sampling": True})

    return {
        "schema_version": 1,
        "scenario": scenario,
        "network_id": f"{NETWORK_ID_PREFIX}{scenario}",
        "duration_scale": duration_scale,
        "warmup_secs": effective_warmup,
        "cycles": effective_cycles,
        "nodes": effective_nodes,
        "total_duration_s": round(cursor, 3),
        "ant_quic_version": ant_quic_version,
        "stage4_remigration_supported": stage4_ok,
        "stage4_skip_reason": None if stage4_ok else stage4_reason,
        "windows": windows,
    }


# ---------------------------------------------------------------------------
# Telemetry, Proc Sampling & Hourly Gzip Log Rotation
# ---------------------------------------------------------------------------


def parse_smaps_rollup_anon_mb(text: str) -> float | None:
    for line in text.splitlines():
        if line.startswith("Anonymous:"):
            parts = line.split()
            if len(parts) >= 2:
                try:
                    return int(parts[1]) / 1024.0
                except ValueError:
                    return None
    return None


def sample_proc_stats(pid: int) -> tuple[float | None, float | None, int | None, int | None]:
    """Return (rss_mb, anon_mb, fd_count, threads) from /proc/<pid>."""
    if sys.platform != "linux":
        return None, None, None, None
    rss_mb: float | None = None
    anon_mb: float | None = None
    threads: int | None = None
    fd_count: int | None = None
    try:
        for line in Path(f"/proc/{pid}/status").read_text(encoding="utf-8").splitlines():
            if line.startswith("VmRSS:"):
                rss_mb = int(line.split()[1]) / 1024.0
            elif line.startswith("RssAnon:") and anon_mb is None:
                anon_mb = int(line.split()[1]) / 1024.0
            elif line.startswith("Threads:"):
                threads = int(line.split()[1])
    except (OSError, ValueError, IndexError):
        pass
    try:
        smaps_text = Path(f"/proc/{pid}/smaps_rollup").read_text(encoding="utf-8")
        parsed_anon = parse_smaps_rollup_anon_mb(smaps_text)
        if parsed_anon is not None:
            anon_mb = parsed_anon
    except OSError:
        pass
    try:
        fd_count = sum(1 for _ in Path(f"/proc/{pid}/fd").iterdir())
    except OSError:
        pass
    return rss_mb, anon_mb, fd_count, threads


class LogRotator:
    """Hourly copytruncate gzip rotation of daemon logs with a strict byte cap."""

    def __init__(
        self,
        archive_dir: Path,
        *,
        interval_secs: float = LOG_ROTATE_INTERVAL_SECS,
        cap_bytes: int = DEFAULT_LOG_CAP_BYTES,
    ) -> None:
        self.archive_dir = archive_dir
        self.archive_dir.mkdir(parents=True, exist_ok=True)
        self.interval_secs = interval_secs
        self.cap_bytes = cap_bytes
        self._last_rotate_mono = time.monotonic()
        self.rotations = 0
        self.pruned_files = 0

    def maybe_rotate(self, log_paths: list[Path], *, now_mono: float | None = None, force: bool = False) -> int:
        now = time.monotonic() if now_mono is None else now_mono
        if not force and (now - self._last_rotate_mono) < self.interval_secs:
            return 0
        self._last_rotate_mono = now
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        rotated = 0
        for log_path in log_paths:
            if not log_path.is_file():
                continue
            try:
                if log_path.stat().st_size == 0:
                    continue
                gz_name = f"{log_path.stem}_{stamp}_{self.rotations:04d}.log.gz"
                gz_path = self.archive_dir / gz_name
                with log_path.open("rb") as src, gzip.open(gz_path, "wb") as dst:
                    shutil.copyfileobj(src, dst, length=256 * 1024)
                with log_path.open("r+b") as fh:
                    fh.truncate(0)
                rotated += 1
                self.rotations += 1
            except OSError:
                continue
        self._enforce_cap()
        return rotated

    def _enforce_cap(self) -> None:
        archives = sorted(
            (p for p in self.archive_dir.glob("*.log.gz") if p.is_file()),
            key=lambda p: p.stat().st_mtime,
        )
        total = sum(p.stat().st_size for p in archives)
        while total > self.cap_bytes and archives:
            oldest = archives.pop(0)
            try:
                sz = oldest.stat().st_size
                oldest.unlink()
                total -= sz
                self.pruned_files += 1
            except OSError:
                break


# ---------------------------------------------------------------------------
# Extended Netns Lab & Daemon Handle (Subclassing nat-matrix-x0x.py)
# ---------------------------------------------------------------------------


def build_nat_ruleset(
    nat_mode: str,
    wan_ip: str,
    peer_ip: str,
    lan_idx: int,
    *,
    allow_relay_dnat: bool = False,
    relay_ips: tuple[str, ...] = ("198.52.3.10",),
) -> str:
    """Build nftables NAT + filter ruleset supporting full_cone, port_restricted, random_edm."""
    if nat_mode not in ("port_restricted", "random_edm", "full_cone"):
        raise ValueError(f"unsupported nat_mode: {nat_mode!r}")
    if nat_mode == "full_cone":
        dnat = textwrap.dedent(
            f"""\
                chain prerouting {{
                    type nat hook prerouting priority -100; policy accept;
                    iifname "wan0" ip daddr {wan_ip} udp dport 5483 counter dnat to {peer_ip}:5483 comment "full_cone_dnat"
                }}
            """
        )
        post = (
            f'        oifname "wan0" ip saddr {peer_ip} udp sport 5483 counter snat to {wan_ip}:5483 comment "full_cone_snat"\n'
            f'        oifname "wan0" ip saddr 10.10.{lan_idx}.0/24 meta l4proto udp counter masquerade comment "nat_masq"\n'
        )
        extra_fwd = f'        iifname "wan0" oifname "lan0" ip daddr {peer_ip} udp dport 5483 counter accept comment "full_cone_inbound"\n'
    else:
        masq = "masquerade fully-random" if nat_mode == "random_edm" else "masquerade"
        dnat = ""
        extra_fwd = ""
        if allow_relay_dnat and relay_ips:
            dnat_lines = "\n".join(
                f'        iifname "wan0" ip saddr {rip} ip daddr {wan_ip} udp dport 5483 counter dnat to {peer_ip}:5483 comment "relay_dnat"'
                for rip in relay_ips
            )
            dnat = f"    chain prerouting {{\n        type nat hook prerouting priority -100; policy accept;\n{dnat_lines}\n    }}\n"
            extra_fwd = "".join(
                f'        iifname "wan0" oifname "lan0" ip saddr {rip} counter accept comment "relay_forward"\n'
                for rip in relay_ips
            )
        post = f'        oifname "wan0" ip saddr 10.10.{lan_idx}.0/24 meta l4proto udp counter {masq} comment "nat_masq"\n'

    return (
        "flush ruleset\n"
        "table ip nat {\n"
        f"{dnat}"
        "    chain postrouting {\n"
        "        type nat hook postrouting priority 100; policy accept;\n"
        f"{post}"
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
        f"{extra_fwd}"
        '        iifname "wan0" oifname "lan0" ct state established,related counter accept comment "nat_established"\n'
        '        iifname "wan0" oifname "lan0" counter drop comment "nat_unsolicited_drop"\n'
        "    }\n"
        "}\n"
    )


class ResilienceDaemon(NAT.X0xdHandle):  # type: ignore[misc]
    """Extends nat-matrix-x0x.X0xdHandle with role metadata, restart/SIGKILL, and raw HTTP helpers."""

    def __init__(
        self,
        name: str,
        role: str,
        ns: str,
        binary: Path,
        config_text: str,
        work_dir: Path,
        log_path: Path,
        *,
        sentinel: bool = False,
        ephemeral: bool = False,
        segment: str = "wan",
    ) -> None:
        self.role = role
        self.sentinel = sentinel
        self.ephemeral = ephemeral
        self.segment = segment
        self.binary = binary
        self.generation = 1
        self.offline = False
        self.initial_agent_id = ""
        self.log_scan_offset = 0
        self.down_windows: list[tuple[float, float]] = []
        self._down_start: float | None = None
        super().__init__(name, ns, binary, config_text, work_dir, log_path)

    def wait_ready(self, timeout_s: float = 30.0) -> None:
        super().wait_ready(timeout_s=timeout_s)
        if not self.initial_agent_id:
            self.initial_agent_id = self.agent_id
        self.offline = False
        if self._down_start is not None:
            self.down_windows.append((self._down_start, time.monotonic()))
            self._down_start = None

    def api_req_raw(
        self, method: str, path: str, body: dict[str, Any] | None = None, timeout: float = 15.0
    ) -> tuple[int, dict[str, Any]]:
        cmd = [
            "curl",
            "-sS",
            "--max-time",
            str(int(timeout)),
            "-w",
            "\n%{http_code}",
            "-X",
            method,
            "-H",
            f"Authorization: Bearer {self.token}",
        ]
        if body is not None:
            cmd.extend(["-H", "Content-Type: application/json", "-d", json.dumps(body)])
        cmd.append(f"http://127.0.0.1:12700{path}")
        try:
            res = NAT.netns_exec(self.ns, cmd, check=False, timeout=timeout + 5.0)
        except subprocess.TimeoutExpired:
            return 0, {"ok": False, "timeout": True, "error": "subprocess_timeout"}
        if res.returncode != 0:
            return 0, {"ok": False, "curl_rc": res.returncode, "error": res.stderr.strip()[:200]}
        raw_out = res.stdout.rstrip("\n")
        body_text, sep, status_str = raw_out.rpartition("\n")
        if not sep:
            status_str, body_text = raw_out, ""
        try:
            code = int(status_str.strip())
        except ValueError:
            code = 0
        try:
            parsed = json.loads(body_text) if body_text.strip() else {}
        except ValueError:
            parsed = {"raw": body_text[:300]}
        return code, parsed if isinstance(parsed, dict) else {"data": parsed}

    def dm_diag(self) -> dict[str, Any]:
        code, body = self.api_req_raw("GET", "/diagnostics/dm", timeout=10.0)
        return body if code == 200 else {}

    def kill_sigkill(self) -> None:
        self.offline = True
        self._down_start = time.monotonic()
        if self.proc.poll() is None:
            try:
                self.proc.kill()
            except PermissionError:
                NAT.sudo_cmd(["kill", "-9", str(self.proc.pid)], check=False)
            try:
                self.proc.wait(timeout=4.0)
            except subprocess.TimeoutExpired:
                pass
        if not self._log_fp.closed:
            self._log_fp.close()

    def stop_sigterm(self, grace: float = 5.0) -> tuple[bool, float]:
        self.offline = True
        self._down_start = time.monotonic()
        t0 = time.monotonic()
        clean = True
        if self.proc.poll() is None:
            try:
                self.proc.terminate()
            except PermissionError:
                NAT.sudo_cmd(["kill", "-15", str(self.proc.pid)], check=False)
            try:
                rc = self.proc.wait(timeout=grace)
                clean = rc == 0
            except subprocess.TimeoutExpired:
                clean = False
                self.kill_sigkill()
        if not self._log_fp.closed:
            self._log_fp.close()
        return clean, round(time.monotonic() - t0, 3)

    def restart(self, *, timeout_s: float = 30.0) -> float:
        if self.proc.poll() is None:
            self.stop_sigterm()
        self.generation += 1
        t0 = time.monotonic()
        self._log_fp = open(self.log_path, "a", encoding="utf-8")
        env = os.environ.copy()
        env["HOME"] = str(self.work_dir)
        env["XDG_DATA_HOME"] = str(self.work_dir / "xdg-data")
        env["XDG_CONFIG_HOME"] = str(self.work_dir / "xdg-config")
        env["RUST_LOG"] = env.get(
            "X0X_RESILIENCE_LOG",
            "info,ant_quic::masque=debug,ant_quic::p2p_endpoint::relay_punch=debug,x0x::relay=debug",
        )
        prefix = ["sudo", "-n", "-E"] if os.geteuid() != 0 else []
        cmd = prefix + ["ip", "netns", "exec", self.ns] + daemon_cli_args(self.binary, self.config_path)
        self.proc = subprocess.Popen(cmd, stdout=self._log_fp, stderr=subprocess.STDOUT, env=env)
        self.wait_ready(timeout_s=timeout_s)
        return round(time.monotonic() - t0, 3)

    def read_new_log_lines(self) -> list[str]:
        if not self.log_path.is_file():
            return []
        try:
            size = self.log_path.stat().st_size
            if size < self.log_scan_offset:
                # Log was copytruncated by LogRotator.
                self.log_scan_offset = 0
            with self.log_path.open("rb") as fh:
                fh.seek(self.log_scan_offset)
                chunk = fh.read()
                self.log_scan_offset = fh.tell()
            return chunk.decode("utf-8", errors="replace").splitlines() if chunk else []
        except OSError:
            return []


class ResilienceNetnsLab(NAT.X0xNetnsLab):  # type: ignore[misc]
    """Extends X0xNetnsLab with ext4 data root, two-segment wan_bridge, PMTU/partition controls."""

    def __init__(
        self,
        scenario: str,
        binary: Path,
        artifacts_dir: Path,
        *,
        data_root: Path = DEFAULT_DATA_ROOT,
    ) -> None:
        super().__init__(scenario, binary, artifacts_dir)
        # Replace default /tmp temp_root with ext4 data_root (/var/tmp/x0x-resilience/<run>).
        shutil.rmtree(self.temp_root, ignore_errors=True)
        run_id = f"{scenario}_{os.getpid()}_{int(time.time())}"
        self.temp_root = data_root / run_id
        self.temp_root.mkdir(parents=True, exist_ok=True)
        self.network_id = f"{NETWORK_ID_PREFIX}{scenario}"
        self.wan_core_namespaces: set[str] = set()
        self.ephemeral_daemons: list[ResilienceDaemon] = []
        self._bridge_ns: str | None = None
        self._veth_seq = 0

    def build_two_segment_wan(self, *, mtu: int = 1500) -> dict[str, str]:
        """Create wan_west <-> wan_bridge <-> wan_east routed segments (IPv4 + IPv6)."""
        west = self.add_ns("wan_w")
        bridge = self.add_ns("wan_br")
        east = self.add_ns("wan_e")
        for ns in (west, bridge, east):
            self.enable_forwarding(ns, ipv4=True, ipv6=True)
            self.wan_core_namespaces.add(ns)
        self._bridge_ns = bridge

        # West <-> Bridge: 198.52.250.0/24 & 3fff:100:250::/64
        self.link_veth(
            west, "to_br", bridge, "br_west",
            v4_a="198.52.250.1/24", v4_b="198.52.250.2/24",
            v6_a="3fff:100:250::1/64", v6_b="3fff:100:250::2/64",
            mtu=mtu,
        )
        # Bridge <-> East: 198.52.251.0/24 & 3fff:100:251::/64
        self.link_veth(
            bridge, "br_east", east, "to_br",
            v4_a="198.52.251.1/24", v4_b="198.52.251.2/24",
            v6_a="3fff:100:251::1/64", v6_b="3fff:100:251::2/64",
            mtu=mtu,
        )
        # Route west subnets (198.52.1..127.0/24) and east subnets (198.52.128..249.0/24) via bridge.
        NAT.netns_exec(west, ["ip", "-4", "route", "add", "198.52.128.0/17", "via", "198.52.250.2"])
        NAT.netns_exec(east, ["ip", "-4", "route", "add", "198.52.0.0/17", "via", "198.52.251.1"])
        NAT.netns_exec(bridge, ["ip", "-4", "route", "add", "198.52.0.0/17", "via", "198.52.250.1"])
        NAT.netns_exec(bridge, ["ip", "-4", "route", "add", "198.52.128.0/17", "via", "198.52.251.2"])
        NAT.netns_exec(west, ["ip", "-6", "route", "add", "3fff:100:8000::/33", "via", "3fff:100:250::2"])
        NAT.netns_exec(east, ["ip", "-6", "route", "add", "3fff:100::/33", "via", "3fff:100:251::1"])
        NAT.netns_exec(bridge, ["ip", "-6", "route", "add", "3fff:100::/33", "via", "3fff:100:250::1"])
        NAT.netns_exec(bridge, ["ip", "-6", "route", "add", "3fff:100:8000::/33", "via", "3fff:100:251::2"])
        return {"wan_west": west, "wan_bridge": bridge, "wan_east": east}

    def add_wan_host(
        self,
        wan_ns: str,
        role: str,
        subnet_octet: int,
        *,
        enable_v6: bool = False,
        v6_only: bool = False,
        v6_hemi: str = "10",
        mtu: int = 1500,
    ) -> tuple[str, str, str | None]:
        """Attach a public/WAN host namespace to wan_ns on 198.52.<subnet_octet>.10."""
        ns = self.add_ns(role)
        self._veth_seq += 1
        wan_if = f"w_{self._veth_seq}"
        v4_a = None if v6_only else f"198.52.{subnet_octet}.1/24"
        v4_b = None if v6_only else f"198.52.{subnet_octet}.10/24"
        v6_prefix = f"3fff:100:{v6_hemi}{subnet_octet:02x}"
        v6_a = f"{v6_prefix}::1/64" if (enable_v6 or v6_only) else None
        v6_b = f"{v6_prefix}::10/64" if (enable_v6 or v6_only) else None
        self.link_veth(wan_ns, wan_if, ns, "eth0", v4_a=v4_a, v4_b=v4_b, v6_a=v6_a, v6_b=v6_b, mtu=mtu)
        if not v6_only:
            NAT.netns_exec(ns, ["ip", "-4", "route", "add", "default", "via", f"198.52.{subnet_octet}.1"])
        if enable_v6 or v6_only:
            NAT.netns_exec(ns, ["ip", "-6", "route", "add", "default", "via", f"{v6_prefix}::1"])
        else:
            NAT.netns_exec(ns, ["sysctl", "-q", "-w", "net.ipv6.conf.all.disable_ipv6=1"])
        return ns, f"198.52.{subnet_octet}.10", (f"{v6_prefix}::10" if (enable_v6 or v6_only) else None)

    def add_nat_peer_slot(
        self,
        wan_ns: str,
        slot_name: str,
        nat_mode: str,
        wan_octet: int,
        lan_octet: int,
        *,
        allow_relay_dnat: bool = False,
        relay_ips: tuple[str, ...] = ("198.52.3.10",),
        mtu: int = 1500,
        netem: bool = False,
    ) -> tuple[str, str, str, str]:
        router_ns = self.add_ns(f"r_{slot_name}")
        peer_ns = self.add_ns(f"p_{slot_name}")
        self.enable_forwarding(router_ns, ipv4=True, ipv6=False)
        NAT.netns_exec(router_ns, ["sysctl", "-q", "-w", "net.ipv6.conf.all.disable_ipv6=1"])
        NAT.netns_exec(peer_ns, ["sysctl", "-q", "-w", "net.ipv6.conf.all.disable_ipv6=1"])
        self._veth_seq += 1
        wan_ip = f"198.52.{wan_octet}.10"
        peer_ip = f"10.10.{lan_octet}.2"
        self.link_veth(
            wan_ns, f"wr_{self._veth_seq}", router_ns, "wan0",
            v4_a=f"198.52.{wan_octet}.1/24", v4_b=f"{wan_ip}/24", mtu=mtu,
        )
        self.link_veth(
            router_ns, "lan0", peer_ns, "eth0",
            v4_a=f"10.10.{lan_octet}.1/24", v4_b=f"{peer_ip}/24", mtu=mtu,
        )
        NAT.netns_exec(router_ns, ["ip", "-4", "route", "add", "default", "via", f"198.52.{wan_octet}.1"])
        NAT.netns_exec(peer_ns, ["ip", "-4", "route", "add", "default", "via", f"10.10.{lan_octet}.1"])
        ruleset = build_nat_ruleset(
            nat_mode, wan_ip, peer_ip, lan_octet, allow_relay_dnat=allow_relay_dnat, relay_ips=relay_ips
        )
        self.apply_nft(router_ns, ruleset)
        if netem:
            self.add_netem(router_ns, "wan0", delay_ms=15, jitter_ms=3, loss_pct=0.5)
        return router_ns, peer_ns, wan_ip, peer_ip

    def set_netem_impaired(
        self,
        ns_name: str,
        dev: str,
        *,
        delay_ms: int,
        jitter_ms: int,
        loss_pct: float,
        loss_corr_pct: float = 0.0,
        reorder_pct: float = 0.0,
        reorder_corr_pct: float = 0.0,
    ) -> None:
        cmd = ["tc", "qdisc", "replace", "dev", dev, "root", "netem", "delay", f"{delay_ms}ms", f"{jitter_ms}ms"]
        if loss_pct > 0:
            cmd.extend(["loss", f"{loss_pct}%"])
            if loss_corr_pct > 0:
                cmd.append(f"{loss_corr_pct}%")
        if reorder_pct > 0:
            cmd.extend(["reorder", f"{reorder_pct}%"])
            if reorder_corr_pct > 0:
                cmd.append(f"{reorder_corr_pct}%")
        NAT.netns_exec(ns_name, cmd)

    def clear_netem(self, ns_name: str, dev: str) -> None:
        NAT.netns_exec(ns_name, ["tc", "qdisc", "del", "dev", dev, "root"], check=False)

    def set_bridge_policy(
        self,
        *,
        partition: str = "none",
        drop_pmtu_icmp: bool = False,
        direct_block_pair: tuple[str, str] | None = None,
        blackhole_ip: str | None = None,
    ) -> None:
        """Apply atomic nftables ruleset on wan_bridge (or single wan) for partition/PMTU/block faults."""
        ns = self._bridge_ns or self.ns("wan")
        rules: list[str] = []
        if partition == "symmetric":
            rules.append('iifname "br_west" oifname "br_east" counter drop comment "part_sym_w2e"')
            rules.append('iifname "br_east" oifname "br_west" counter drop comment "part_sym_e2w"')
        elif partition == "asymmetric_w2e":
            rules.append('iifname "br_west" oifname "br_east" counter drop comment "part_asym_w2e"')
        if drop_pmtu_icmp:
            rules.append('icmp type destination-unreachable counter drop comment "pmtu_drop_v4"')
            rules.append('icmpv6 type packet-too-big counter drop comment "pmtu_drop_v6"')
        if direct_block_pair is not None:
            wa, wb = direct_block_pair
            rules.append(f'ip saddr {wa} ip daddr {wb} counter drop comment "direct_block_ab"')
            rules.append(f'ip saddr {wb} ip daddr {wa} counter drop comment "direct_block_ba"')
        if blackhole_ip is not None:
            rules.append(f'ip saddr {blackhole_ip} counter drop comment "rel_blackhole_src"')
            rules.append(f'ip daddr {blackhole_ip} counter drop comment "rel_blackhole_dst"')
        body = "\n        ".join(rules)
        ruleset = (
            "flush ruleset\n"
            "table inet res_faults {\n"
            "    chain forward {\n"
            "        type filter hook forward priority 0; policy accept;\n"
            f"        {body}\n"
            "    }\n"
            "}\n"
        )
        self.apply_nft(ns, ruleset)

    def set_bridge_mtu(self, mtu: int) -> None:
        if self._bridge_ns is None:
            return
        for dev in ("br_west", "br_east"):
            NAT.netns_exec(self._bridge_ns, ["ip", "link", "set", dev, "mtu", str(mtu)])

    def start_resilience_daemon(
        self,
        name: str,
        role: str,
        ns_name: str,
        *,
        bind_address: str,
        bootstrap_peers: list[str],
        relay_service_enabled: bool | None = None,
        gossip_relay: bool | None = None,
        peer_relay: dict[str, Any] | None = None,
        sentinel: bool = False,
        ephemeral: bool = False,
        segment: str = "wan",
        wait_ready: bool = True,
    ) -> ResilienceDaemon:
        work_dir = self.temp_root / name
        work_dir.mkdir(parents=True, exist_ok=True)
        cfg = render_daemon_config(
            scenario=self.scenario,
            data_dir=work_dir / "data",
            identity_dir=work_dir / "identity",
            bind_address=bind_address,
            bootstrap_peers=bootstrap_peers,
            relay_service_enabled=relay_service_enabled,
            gossip_relay=gossip_relay,
            peer_relay=peer_relay,
        )
        log_path = self.artifacts_dir / "logs" / f"{name}.log"
        log_path.parent.mkdir(parents=True, exist_ok=True)
        handle = ResilienceDaemon(
            name,
            role,
            ns_name,
            self.binary,
            cfg,
            work_dir,
            log_path,
            sentinel=sentinel,
            ephemeral=ephemeral,
            segment=segment,
        )
        if ephemeral:
            self.ephemeral_daemons.append(handle)
        else:
            self.daemons.append(handle)
        if wait_ready:
            handle.wait_ready()
        return handle

    def cleanup(self) -> None:
        for d in self.ephemeral_daemons:
            try:
                d.kill_sigkill()
            except Exception:
                pass
        super().cleanup()


# ---------------------------------------------------------------------------
# Gate Evaluation & Summary / Markdown Rendering (Pure, Unit-Testable)
# ---------------------------------------------------------------------------


def _mk_check(
    cid: str, name: str, threshold: str, observed: str, status: str
) -> dict[str, Any]:
    return {
        "id": cid,
        "name": name,
        "threshold": threshold,
        "observed": observed,
        "status": status,
        "passed": status in ("PASS", "SKIP", "no-baseline", "REPORT-ONLY"),
    }


def evaluate_gates(
    scenario: str,
    metrics: dict[str, Any],
    *,
    baseline: dict[str, Any] | None = None,
) -> tuple[list[dict[str, Any]], str]:
    """Evaluate PLAN.md pass gates for r0b, r2, or r6.

    Gates that require ``baseline-0621.json`` report ``status="no-baseline"``
    (non-failing) when ``baseline`` is None.
    """
    checks: list[dict[str, Any]] = []

    iso_ok = bool(metrics.get("isolation_verified", False))
    checks.append(
        _mk_check(
            "isolation",
            "Namespace & config isolation pre-flight",
            "0 non-lab routes, 0 host-uplink veths",
            f"verified={iso_ok}",
            "PASS" if iso_ok else "FAIL",
        )
    )

    exits = int(metrics.get("unexpected_exits", 0))
    panics = int(metrics.get("panic_lines", 0))
    sqlite_errs = int(metrics.get("sqlite_errors", 0))
    id_drifts = int(metrics.get("agent_id_drifts", 0))
    hard_ok = exits == 0 and panics == 0 and sqlite_errs == 0 and id_drifts == 0
    checks.append(
        _mk_check(
            "zero_crashes",
            "Zero crashes / panics / SQLite errors / identity drifts",
            "0 exits, 0 panics, 0 sqlite errors, 0 agent_id drifts",
            f"exits={exits}, panics={panics}, sqlite={sqlite_errs}, id_drifts={id_drifts}",
            "PASS" if hard_ok else "FAIL",
        )
    )

    unallow_errs = int(metrics.get("unallowlisted_error_classes", 0))
    checks.append(
        _mk_check(
            "log_cleanliness",
            "Unallowlisted ERROR classes during load",
            "0 unallowlisted ERROR classes",
            f"{unallow_errs} unallowlisted",
            "PASS" if unallow_errs == 0 else "FAIL",
        )
    )

    def add_bw_gate(obs_bw: float | None, label: str = "Bandwidth vs v0.62.1 baseline") -> None:
        base_bw = None
        if isinstance(baseline, dict):
            bmap = baseline.get("bytes_per_node_per_hour")
            if isinstance(bmap, dict) and bmap:
                vals = [float(v) for v in bmap.values() if isinstance(v, (int, float)) and v > 0]
                if vals:
                    base_bw = statistics.fmean(vals)
        if base_bw is None:
            checks.append(
                _mk_check(
                    "bandwidth_vs_baseline",
                    label,
                    "<= 1.15x baseline-0621.json",
                    f"observed={obs_bw} MiB/node/h (no baseline supplied)",
                    "no-baseline",
                )
            )
            return
        if obs_bw is None:
            checks.append(
                _mk_check("bandwidth_vs_baseline", label, f"<= {1.15 * base_bw:.2f} MiB/node/h", "no samples", "FAIL")
            )
            return
        limit = max(1.15 * base_bw, base_bw + 1.8)
        checks.append(
            _mk_check(
                "bandwidth_vs_baseline",
                label,
                f"<= {limit:.2f} MiB/node/h (1.15x of {base_bw:.2f})",
                f"{obs_bw:.2f} MiB/node/h",
                "PASS" if obs_bw <= limit else "FAIL",
            )
        )

    max_fd = metrics.get("max_fd_drift_pct")
    max_thr = metrics.get("max_thread_drift_pct")
    if scenario in ("r2", "r6"):
        fd_ok = max_fd is not None and float(max_fd) <= 20.0
        thr_ok = max_thr is not None and float(max_thr) <= 10.0
        checks.append(
            _mk_check(
                "fd_thread_drift",
                "FD & thread drift vs loaded baseline",
                "FD <= +20%, threads <= +10%",
                f"FD={max_fd}%, threads={max_thr}%",
                "PASS" if (fd_ok and thr_ok) else "FAIL",
            )
        )

    if scenario == "r0b":
        has_cal = (
            metrics.get("r1_dm_pct") is not None
            and metrics.get("r4_conv_p95_s") is not None
            and metrics.get("r5a_dm_pct") is not None
        )
        checks.append(
            _mk_check(
                "r0b_calibration_complete",
                "R0b calibration metrics populated",
                "R1-lite, R4 convergence, R5a netem measured",
                f"r1_dm={metrics.get('r1_dm_pct')}%, r4_p95={metrics.get('r4_conv_p95_s')}s, r5a_dm={metrics.get('r5a_dm_pct')}%",
                "PASS" if has_cal else "FAIL",
            )
        )

    elif scenario == "r2":
        ca_pass = int(metrics.get("cycle_a_passed", 0))
        ca_total = int(metrics.get("cycle_a_total", 12))
        ca_prod_fail = int(metrics.get("cycle_a_product_failures", 0))
        ca_infra_rerun = int(metrics.get("cycle_a_infra_reruns", 0))
        ca_gen_ok = bool(metrics.get("cycle_a_generation_preserved", False))
        ca_fo_p95 = metrics.get("cycle_a_failover_p95_s")
        ca_ok = (
            ca_total > 0
            and ca_pass == ca_total
            and ca_prod_fail == 0
            and ca_infra_rerun <= 1
            and ca_gen_ok
            and (ca_fo_p95 is not None and float(ca_fo_p95) <= 2.0)
        )
        checks.append(
            _mk_check(
                "r2_cycle_a",
                "R2 Cycle A: 0x50C6 migration + 0x50C7 standby failover",
                f"{ca_total}/{ca_total}, 0 product fails, <=1 infra rerun, gen preserved, failover p95 <= 2.0s",
                f"{ca_pass}/{ca_total} ok, prod_fail={ca_prod_fail}, infra_reruns={ca_infra_rerun}, gen_ok={ca_gen_ok}, p95={ca_fo_p95}s",
                "PASS" if ca_ok else "FAIL",
            )
        )

        s4_status = str(metrics.get("cycle_a_stage4_status", "SKIP"))
        s4_detail = str(metrics.get("cycle_a_stage4_detail", STAGE4_SKIP_REASON))
        checks.append(
            _mk_check(
                "r2_cycle_a_stage4",
                "R2 Cycle A Stage 4: re-migrate direct after 0x50C7 rollback",
                "PASS if ant-quic >= 0.37.4; SKIP if < 0.37.4",
                s4_detail,
                s4_status if s4_status in ("PASS", "FAIL", "SKIP") else "FAIL",
            )
        )

        cb_pass = int(metrics.get("cycle_b_passed", 0))
        cb_total = int(metrics.get("cycle_b_total", 6))
        cb_max = metrics.get("cycle_b_failover_max_s")
        cb_dm = metrics.get("cycle_b_dm_pct")
        cb_ok = (
            cb_total > 0
            and cb_pass == cb_total
            and (cb_max is not None and float(cb_max) <= 20.0)
            and (cb_dm is not None and float(cb_dm) >= 97.0)
        )
        checks.append(
            _mk_check(
                "r2_cycle_b",
                "R2 Cycle B: rel1 SIGKILL/blackhole -> rel2 failover",
                f"{cb_total}/{cb_total} <= 20s, DM >= 97.0%",
                f"{cb_pass}/{cb_total}, max_failover={cb_max}s, dm={cb_dm}%",
                "PASS" if cb_ok else "FAIL",
            )
        )

        cc_status = str(metrics.get("cycle_c_status", "FAIL"))
        cc_detail = str(metrics.get("cycle_c_detail", ""))
        checks.append(
            _mk_check(
                "r2_cycle_c",
                "R2 Cycle C: PeerRelay 0x11 fallback (MASQUE disabled)",
                "100% RelayedDm + direct recovery (or SKIP if unsupported)",
                cc_detail or cc_status,
                cc_status if cc_status in ("PASS", "FAIL", "SKIP") else "FAIL",
            )
        )

        max_rss = metrics.get("max_rss_mb")
        checks.append(
            _mk_check(
                "rss_runaway_guard",
                "2 h arm runaway-OOM guard (RSS slope report-only)",
                "max RSS <= 512 MB",
                f"max_rss={max_rss} MB (slope={metrics.get('rss_slope_mb_per_h')} MB/h report-only)",
                "PASS" if (max_rss is not None and float(max_rss) <= 512.0) else "FAIL",
            )
        )
        add_bw_gate(metrics.get("bandwidth_mib_per_node_h"))

    elif scenario == "r6":
        anon_slope = metrics.get("sentinel_max_trailing4h_anon_slope_mb_per_h")
        checks.append(
            _mk_check(
                "sentinel_trailing4h_anon_slope",
                "Sentinel trailing-4h anon RSS slope",
                "<= 2.0 MB/h",
                f"max={anon_slope} MB/h",
                "PASS" if (anon_slope is not None and float(anon_slope) <= 2.0) else "FAIL",
            )
        )
        rss_ratio = metrics.get("sentinel_max_final_over_t60")
        checks.append(
            _mk_check(
                "sentinel_rss_ratio_t60",
                "Sentinel final RSS / loaded_t60 ratio",
                "<= 1.40x",
                f"max={rss_ratio}x",
                "PASS" if (rss_ratio is not None and float(rss_ratio) <= 1.40) else "FAIL",
            )
        )
        churn_drift = metrics.get("churn_max_gen_drift_pct")
        if churn_drift is not None:
            checks.append(
                _mk_check(
                    "churn_rss_drift",
                    "Churned node gen2_3 -> last_3 RSS drift",
                    "<= +10.0%",
                    f"max={churn_drift:+.2f}%",
                    "PASS" if float(churn_drift) <= 10.0 else "FAIL",
                )
            )
        cg = metrics.get("clean_gossip_pct")
        cd = metrics.get("clean_dm_pct")
        checks.append(
            _mk_check(
                "clean_window_delivery",
                "Clean-window delivery (gossip & DM)",
                "gossip >= 99.5%, DM >= 99.0%",
                f"gossip={cg}%, DM={cd}%",
                "PASS" if (cg is not None and cd is not None and float(cg) >= 99.5 and float(cd) >= 99.0) else "FAIL",
            )
        )
        og = metrics.get("overall_gossip_pct")
        od = metrics.get("overall_dm_pct")
        ob = metrics.get("outbox_settlement_pct")
        checks.append(
            _mk_check(
                "chaos_delivery",
                "Chaos-inclusive delivery (gossip, DM, outbox)",
                "gossip >= 98.5%, DM >= 97.5%, outbox == 100.0%",
                f"gossip={og}%, DM={od}%, outbox={ob}%",
                "PASS"
                if (
                    og is not None
                    and od is not None
                    and ob is not None
                    and float(og) >= 98.5
                    and float(od) >= 97.5
                    and float(ob) >= 100.0
                )
                else "FAIL",
            )
        )
        part_ok_cnt = int(metrics.get("partition_converged", 0))
        part_total = int(metrics.get("partition_total", 0))
        part_p95 = metrics.get("partition_conv_p95_s")
        checks.append(
            _mk_check(
                "partition_convergence",
                "Partition cycles convergence (symmetric + asymmetric)",
                "100% converge, p95 <= 30.0s",
                f"{part_ok_cnt}/{part_total} converged, p95={part_p95}s",
                "PASS"
                if (part_total > 0 and part_ok_cnt == part_total and part_p95 is not None and float(part_p95) <= 30.0)
                else "FAIL",
            )
        )
        base_conv = (baseline or {}).get("convergence_s", {}).get("p95") if isinstance(baseline, dict) else None
        if base_conv is None:
            checks.append(
                _mk_check(
                    "convergence_vs_baseline",
                    "Partition convergence vs v0.62.1 baseline",
                    "<= max(1.25x baseline, baseline + 5s)",
                    f"observed p95={part_p95}s (no baseline supplied)",
                    "no-baseline",
                )
            )
        else:
            conv_lim = max(1.25 * float(base_conv), float(base_conv) + 5.0)
            checks.append(
                _mk_check(
                    "convergence_vs_baseline",
                    "Partition convergence vs v0.62.1 baseline",
                    f"<= {conv_lim:.2f}s (base={base_conv}s)",
                    f"p95={part_p95}s",
                    "PASS" if (part_p95 is not None and float(part_p95) <= conv_lim) else "FAIL",
                )
            )
        mig_rate = metrics.get("relay_migration_rate_pct")
        checks.append(
            _mk_check(
                "relay_migration_rate",
                "Relay->direct migration & standby failover across chaos cycles",
                ">= 95.0%",
                f"{mig_rate}% (stage4={metrics.get('stage4_status', 'SKIP')})",
                "PASS" if (mig_rate is not None and float(mig_rate) >= 95.0) else "FAIL",
            )
        )
        rk_ok = int(metrics.get("rel1_kill_passed", 0))
        rk_tot = int(metrics.get("rel1_kill_total", 0))
        rk_max = metrics.get("rel1_kill_max_s")
        checks.append(
            _mk_check(
                "rel1_crash_failover",
                "Primary relay rel1 SIGKILL failover",
                "100% <= 20.0s",
                f"{rk_ok}/{rk_tot}, max={rk_max}s",
                "PASS" if (rk_tot > 0 and rk_ok == rk_tot and rk_max is not None and float(rk_max) <= 20.0) else "FAIL",
            )
        )
        pm_ok = int(metrics.get("pmtu_recovered", 0))
        pm_tot = int(metrics.get("pmtu_total", 0))
        pm_max = metrics.get("pmtu_recovery_max_s")
        checks.append(
            _mk_check(
                "pmtu_blackhole_recovery",
                "Silent PMTU black-hole recovery (ICMP blocked, MTU 1280)",
                "100% <= 30.0s",
                f"{pm_ok}/{pm_tot}, max={pm_max}s",
                "PASS" if (pm_tot > 0 and pm_ok == pm_tot and pm_max is not None and float(pm_max) <= 30.0) else "FAIL",
            )
        )
        add_bw_gate(metrics.get("clean_bandwidth_mib_per_node_h"), "Clean-window bandwidth vs v0.62.1 baseline")

    overall = "PASS" if all(c["passed"] for c in checks) and not metrics.get("abort_reason") else "FAIL"
    return checks, overall


def render_result_md(summary: dict[str, Any]) -> str:
    lines = [
        f"# x0x Resilience Soak Result — `{summary['scenario']}`",
        "",
        f"**Overall:** **{summary['overall']}**  ",
        f"**Start (UTC):** `{summary['start_utc']}` | **End (UTC):** `{summary['end_utc']}` | **Wall-clock:** `{summary['wall_clock_s']} s`  ",
        f"**Binary:** `{summary.get('binary', 'N/A')}` | **ant-quic:** `{summary.get('ant_quic_version')}` ({summary.get('ant_quic_source')})  ",
        f"**Duration scale:** `{summary.get('duration_scale')}` | **Baseline:** `{summary.get('baseline_path') or 'none'}`",
        "",
    ]
    if summary.get("abort_reason"):
        lines.extend([f"> **ABORT:** `{summary['abort_reason']}`", ""])
    lines.extend(
        [
            "## Gate Evaluation",
            "",
            "| Gate | Threshold | Observed | Status |",
            "|---|---|---|---|",
        ]
    )
    for chk in summary.get("checks", []):
        lines.append(f"| {chk['name']} | {chk['threshold']} | {chk['observed']} | **{chk['status']}** |")
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Live Soak Orchestrator
# ---------------------------------------------------------------------------


@dataclass
class SamplePoint:
    elapsed_s: float
    phase: str
    node: str
    role: str
    sentinel: bool
    generation: int
    rss_mb: float | None
    anon_mb: float | None
    fd_count: int | None
    threads: int | None
    peers: int | None
    tx_bytes: int | None
    rx_bytes: int | None


class ResilienceSoakRunner:
    """Executes r0b, r2, or r6 against real x0xd daemons inside isolated netns."""

    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.scenario: str = args.scenario
        self.out_dir: Path = args.out.resolve()
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.binary: Path = args.binary.resolve()
        self.allowlist = load_error_allowlist(args.allowlist)
        self.baseline: dict[str, Any] | None = None
        if args.baseline and args.baseline.is_file():
            self.baseline = json.loads(args.baseline.read_text(encoding="utf-8"))

        self.aq_ver, self.aq_src = detect_ant_quic_version(
            cargo_lock=args.cargo_lock, binary=self.binary
        )
        self.stage4_ok, self.stage4_reason = stage4_remigration_supported(self.aq_ver)
        self.schedule = build_schedule(
            self.scenario,
            duration_scale=args.duration_scale,
            warmup_secs=args.warmup_secs,
            cycles=args.cycles,
            nodes=args.nodes,
            ant_quic_version=self.aq_ver,
        )

        self.start_utc = utc_now_iso()
        self.end_utc = ""
        self.t0_mono = time.monotonic()
        self.stop_requested = False
        self.abort_reason: str | None = None
        self.isolation_verified = False

        self.samples_csv = self.out_dir / "samples.csv"
        self.events_jsonl = self.out_dir / "events.jsonl"
        self._csv_lock = threading.Lock()
        self._init_outputs()
        self.rotator = LogRotator(self.out_dir / "log_archives")

        self.samples: list[SamplePoint] = []
        self.t60_anchors: dict[str, dict[str, float | None]] = {}
        self.unexpected_exits: list[dict[str, Any]] = []
        self.panic_lines: list[dict[str, Any]] = []
        self.sqlite_errors: list[dict[str, Any]] = []
        self.agent_id_drifts: list[dict[str, Any]] = []
        self.error_classes: dict[str, dict[str, Any]] = {}
        self.metrics: dict[str, Any] = {}
        self._active_lab: ResilienceNetnsLab | None = None
        self._k6_proc: subprocess.Popen[Any] | None = None
        self._tearing_down = False

    def _init_outputs(self) -> None:
        with self.samples_csv.open("w", newline="", encoding="utf-8") as fh:
            csv.writer(fh).writerow(
                [
                    "ts_utc", "elapsed_s", "phase", "node", "role", "sentinel", "generation",
                    "pid", "rss_mb", "anon_mb", "fd_count", "threads", "health_ok",
                    "peers", "tx_bytes", "rx_bytes",
                ]
            )
        self.events_jsonl.write_text("", encoding="utf-8")

    def _elapsed_s(self) -> float:
        return round(time.monotonic() - self.t0_mono, 2)

    def record_event(self, event: str, phase: str, target: str, outcome: str, detail: Any = None) -> None:
        row = {
            "ts_utc": utc_now_iso(),
            "elapsed_s": self._elapsed_s(),
            "event": event,
            "phase": phase,
            "target": target,
            "outcome": outcome,
            "detail": detail,
        }
        with self._csv_lock, self.events_jsonl.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(row) + "\n")

    def _hard_block(self, reason: str) -> None:
        self.record_event("hard_block", self.scenario, "cluster", "triggered", reason)
        if not self.args.keep_going:
            self.abort_reason = self.abort_reason or reason
            self.stop_requested = True

    def _install_signals(self) -> None:
        def _on_sig(signum: int, _frame: Any) -> None:
            self.stop_requested = True
            self.abort_reason = self.abort_reason or f"signal {signum}"

        signal.signal(signal.SIGINT, _on_sig)
        signal.signal(signal.SIGTERM, _on_sig)

    def sample_telemetry(self, lab: ResilienceNetnsLab, phase: str) -> None:
        ts = utc_now_iso()
        elapsed = self._elapsed_s()
        log_paths: list[Path] = []
        for d in lab.daemons:
            assert isinstance(d, ResilienceDaemon)
            log_paths.append(d.log_path)
            if not d.offline and d.proc.poll() is not None and not self._tearing_down:
                self.unexpected_exits.append({"node": d.name, "rc": d.proc.returncode, "elapsed_s": elapsed})
                self._hard_block(f"unexpected exit on {d.name} rc={d.proc.returncode}")
            self._scan_daemon_logs(d)
            pid = d.proc.pid if (not d.offline and d.proc.poll() is None) else None
            rss, anon, fds, thr = sample_proc_stats(pid) if pid is not None else (None, None, None, None)
            health_ok = 0
            peers: int | None = None
            tx_b: int | None = None
            rx_b: int | None = None
            if pid is not None:
                hc, hb = d.api_req_raw("GET", "/health", timeout=4.0)
                if hc == 200:
                    health_ok = 1
                    peers = int(hb.get("peers", 0) or 0)
                cc, cb = d.api_req_raw("GET", "/diagnostics/connectivity", timeout=5.0)
                if cc == 200:
                    tx_b = int(cb.get("relay", {}).get("bytes_forwarded", 0) or 0)
                    rx_b = int(cb.get("bytes_received", 0) or 0)
                    gc, gb = d.api_req_raw("GET", "/diagnostics/gossip", timeout=5.0)
                    if gc == 200:
                        tx_b = int(gb.get("total_outbound_bytes", tx_b) or tx_b or 0)
                        rx_b = int(gb.get("total_inbound_bytes", rx_b) or rx_b or 0)
            pt = SamplePoint(elapsed, phase, d.name, d.role, d.sentinel, d.generation, rss, anon, fds, thr, peers, tx_b, rx_b)
            self.samples.append(pt)
            with self._csv_lock, self.samples_csv.open("a", newline="", encoding="utf-8") as fh:
                csv.writer(fh).writerow(
                    [
                        ts, elapsed, phase, d.name, d.role, int(d.sentinel), d.generation,
                        pid or "", round(rss, 3) if rss is not None else "",
                        round(anon, 3) if anon is not None else "",
                        fds if fds is not None else "", thr if thr is not None else "",
                        health_ok, peers if peers is not None else "",
                        tx_b if tx_b is not None else "", rx_b if rx_b is not None else "",
                    ]
                )
        self.rotator.maybe_rotate(log_paths)

    def _scan_daemon_logs(self, d: ResilienceDaemon) -> None:
        for line in d.read_new_log_lines():
            if PANIC_RE.search(line):
                self.panic_lines.append({"node": d.name, "line": line[:300]})
                self._hard_block(f"panic on {d.name}: {line[:120]}")
            if SQLITE_ERR_RE.search(line):
                self.sqlite_errors.append({"node": d.name, "line": line[:300]})
                self._hard_block(f"sqlite error on {d.name}: {line[:120]}")
            if ERROR_LINE_RE.search(line):
                cls = normalize_error_class(line)
                allowed = any(pat.search(line) or pat.search(cls) for _, pat in self.allowlist)
                bucket = self.error_classes.setdefault(
                    cls, {"count": 0, "allowed": allowed, "sample_node": d.name, "sample": line[:200]}
                )
                bucket["count"] += 1

    def _capture_loaded_anchor(self, lab: ResilienceNetnsLab, phase_filter: str) -> None:
        for d in lab.daemons:
            rows = [s for s in self.samples if s.node == d.name and s.phase == phase_filter and s.rss_mb is not None]
            tail = rows[-3:] if rows else [s for s in self.samples if s.node == d.name and s.rss_mb is not None][-3:]
            self.t60_anchors[d.name] = {
                "rss_mb": statistics.median([r.rss_mb for r in tail if r.rss_mb is not None]) if tail else None,
                "fd_count": statistics.median([r.fd_count for r in tail if r.fd_count is not None]) if any(r.fd_count is not None for r in tail) else None,
                "threads": statistics.median([r.threads for r in tail if r.threads is not None]) if any(r.threads is not None for r in tail) else None,
            }

    def _probe_peer_relay_support(self) -> tuple[bool, str]:
        tmp_cfg = self.out_dir / "_probe_peer_relay.toml"
        try:
            tmp_cfg.write_text(
                render_daemon_config(
                    scenario=self.scenario,
                    data_dir=self.out_dir / "_probe_data",
                    identity_dir=self.out_dir / "_probe_id",
                    bind_address="0.0.0.0:5483",
                    bootstrap_peers=[],
                    relay_service_enabled=False,
                    peer_relay={"enabled": True, "require_contact_to_relay": False, "fail_threshold": 3, "candidates": []},
                ),
                encoding="utf-8",
            )
            proc = subprocess.run(
                [str(self.binary), "--config", str(tmp_cfg), "--check"],
                text=True, capture_output=True, timeout=10.0, check=False,
            )
            if proc.returncode != 0:
                return False, f"x0xd --check rejected [peer_relay] config (rc={proc.returncode}): {proc.stderr.strip()[:160]}"
            return True, "supported"
        except (OSError, subprocess.SubprocessError) as exc:
            return False, f"peer_relay probe failed: {exc}"
        finally:
            tmp_cfg.unlink(missing_ok=True)

    # ------------------------------------------------------------------
    # Shared KV Convergence & Traffic Helpers
    # ------------------------------------------------------------------

    def _setup_dual_kv_stores(
        self, west_owner: ResilienceDaemon, east_owner: ResilienceDaemon, all_nodes: list[ResilienceDaemon]
    ) -> list[str]:
        stores = [
            (west_owner, f"{NETWORK_ID_PREFIX}{self.scenario}.kv.west"),
            (east_owner, f"{NETWORK_ID_PREFIX}{self.scenario}.kv.east"),
        ]
        store_ids: list[str] = []
        for owner, topic in stores:
            owner.api_req_raw("POST", "/stores", {"name": topic.rsplit(".", 1)[-1], "topic": topic, "policy": "signed"})
            enc = urllib.parse.quote(topic, safe="")
            for node in all_nodes:
                if node.name != owner.name and not node.offline:
                    node.api_req_raw("POST", f"/stores/{enc}/join", {"expected_owner": owner.agent_id})
            store_ids.append(topic)
        return store_ids

    def _kv_state_hash(self, node: ResilienceDaemon, store_ids: list[str]) -> str | None:
        items: list[tuple[str, str, str]] = []
        for sid in sorted(store_ids):
            enc = urllib.parse.quote(sid, safe="")
            code, body = node.api_req_raw("GET", f"/stores/{enc}/keys", timeout=6.0)
            if code != 200:
                return None
            for k in body.get("keys", []):
                items.append((sid, str(k.get("key", "")), str(k.get("content_hash", ""))))
        items.sort()
        return hashlib.sha256(json.dumps(items).encode("utf-8")).hexdigest()

    def _wait_kv_convergence(
        self, nodes: list[ResilienceDaemon], store_ids: list[str], *, min_keys: int, timeout_s: float = 60.0
    ) -> tuple[bool, float]:
        t0 = time.monotonic()
        deadline = t0 + timeout_s
        while time.monotonic() < deadline and not self.stop_requested:
            hashes: set[str] = set()
            ok = True
            for n in nodes:
                if n.offline:
                    continue
                h = self._kv_state_hash(n, store_ids)
                if h is None:
                    ok = False
                    break
                # Ensure minimum key count reached before declaring convergence.
                total_k = 0
                for sid in store_ids:
                    c, b = n.api_req_raw("GET", f"/stores/{urllib.parse.quote(sid, safe='')}/keys", timeout=5.0)
                    if c == 200:
                        total_k += len(b.get("keys", []))
                if total_k < min_keys:
                    ok = False
                    break
                hashes.add(h)
            if ok and len(hashes) == 1:
                return True, round(time.monotonic() - t0, 3)
            time.sleep(1.0)
        return False, round(time.monotonic() - t0, 3)

    def _send_dm_timed(
        self, sender: ResilienceDaemon, target: ResilienceDaemon, payload: str, *, ack_ms: int = 8000
    ) -> tuple[bool, float, str]:
        t0 = time.monotonic()
        b64 = base64.b64encode(payload.encode("utf-8")).decode("ascii")
        code, body = sender.api_req_raw(
            "POST",
            "/direct/send",
            {
                "agent_id": target.agent_id,
                "payload": b64,
                "require_durable_app_ack": False,
                "prefer_raw_quic_if_connected": True,
                "raw_quic_receive_ack_ms": ack_ms,
            },
            timeout=max(12.0, ack_ms / 1000.0 + 4.0),
        )
        lat = round(time.monotonic() - t0, 3)
        ok = code == 200 and bool(body.get("ok"))
        return ok, lat, str(body.get("path", body.get("error", f"http_{code}")))

    def _compute_role_bandwidth_mib_per_h(
        self, *, phase_prefix: str | None = None, phase_suffix: str | None = None
    ) -> dict[str, float]:
        by_node: dict[str, list[SamplePoint]] = {}
        for s in self.samples:
            if phase_prefix and not s.phase.startswith(phase_prefix):
                continue
            if phase_suffix and not s.phase.endswith(phase_suffix):
                continue
            if s.tx_bytes is not None:
                by_node.setdefault(s.node, []).append(s)
        by_role: dict[str, list[float]] = {}
        for pts in by_node.values():
            if len(pts) < 2:
                continue
            dt_h = (pts[-1].elapsed_s - pts[0].elapsed_s) / 3600.0
            if dt_h <= 0:
                continue
            delta_b = max(0, (pts[-1].tx_bytes or 0) - (pts[0].tx_bytes or 0)) + max(
                0, (pts[-1].rx_bytes or 0) - (pts[0].rx_bytes or 0)
            )
            by_role.setdefault(pts[0].role, []).append((delta_b / (1024.0 * 1024.0)) / dt_h)
        return {role: round(statistics.fmean(vals), 4) for role, vals in by_role.items() if vals}

    def _compute_resource_drifts(self) -> tuple[float | None, float | None, float | None, float | None]:
        max_fd: float | None = None
        max_thr: float | None = None
        max_rss: float | None = None
        slopes: list[float] = []
        by_node: dict[str, list[SamplePoint]] = {}
        for s in self.samples:
            by_node.setdefault(s.node, []).append(s)
        for name, pts in by_node.items():
            rss_pts = [(p.elapsed_s, p.rss_mb) for p in pts if p.rss_mb is not None]
            if rss_pts:
                peak = max(v for _, v in rss_pts)
                max_rss = peak if max_rss is None else max(max_rss, peak)
                sl = ols_slope_per_hour(rss_pts)
                if sl is not None:
                    slopes.append(sl)
            anchor = self.t60_anchors.get(name, {})
            base_fd = anchor.get("fd_count") or next((p.fd_count for p in pts if p.fd_count), None)
            base_thr = anchor.get("threads") or next((p.threads for p in pts if p.threads), None)
            last_fd = next((p.fd_count for p in reversed(pts) if p.fd_count is not None), None)
            last_thr = next((p.threads for p in reversed(pts) if p.threads is not None), None)
            if base_fd and base_fd > 0 and last_fd is not None:
                d_fd = ((last_fd - base_fd) / base_fd) * 100.0
                max_fd = d_fd if max_fd is None else max(max_fd, d_fd)
            if base_thr and base_thr > 0 and last_thr is not None:
                d_thr = ((last_thr - base_thr) / base_thr) * 100.0
                max_thr = d_thr if max_thr is None else max(max_thr, d_thr)
        return (
            round(max_fd, 2) if max_fd is not None else None,
            round(max_thr, 2) if max_thr is not None else None,
            round(max_rss, 2) if max_rss is not None else None,
            round(max(slopes), 3) if slopes else None,
        )

    # ------------------------------------------------------------------
    # Scenario R0b: v0.62.1 Calibration (45 min)
    # ------------------------------------------------------------------

    def _run_r0b(self) -> None:
        with ResilienceNetnsLab("r0b", self.binary, self.out_dir, data_root=self.args.data_root) as lab:
            self._active_lab = lab
            segs = lab.build_two_segment_wan(mtu=1500)
            seed_w_ns, seed_w_ip, _ = lab.add_wan_host(segs["wan_west"], "seed_w", 10)
            rel_w_ns, rel_w_ip, _ = lab.add_wan_host(segs["wan_west"], "rel_w", 11)
            seed_e_ns, seed_e_ip, _ = lab.add_wan_host(segs["wan_east"], "seed_e", 130)
            _, prc_a_ns, _, _ = lab.add_nat_peer_slot(segs["wan_west"], "prc_a", "port_restricted", 20, 1)
            _, prc_b_ns, _, _ = lab.add_nat_peer_slot(segs["wan_east"], "prc_b", "port_restricted", 140, 2)
            _, sym_a_ns, _, _ = lab.add_nat_peer_slot(segs["wan_west"], "sym_a", "random_edm", 21, 3)
            _, sym_b_ns, _, _ = lab.add_nat_peer_slot(segs["wan_east"], "sym_b", "random_edm", 141, 4)
            verify_lab_isolation(lab.namespaces, wan_core_namespaces=lab.wan_core_namespaces)
            self.isolation_verified = True

            boots = [f"{seed_w_ip}:5483", f"{rel_w_ip}:5483", f"{seed_e_ip}:5483"]
            seed_w = lab.start_resilience_daemon("seed_w", "seed_full", seed_w_ns, bind_address="0.0.0.0:5483", bootstrap_peers=[], relay_service_enabled=True, gossip_relay=True, segment="west")
            rel_w = lab.start_resilience_daemon("rel_w", "relay", rel_w_ns, bind_address="0.0.0.0:5483", bootstrap_peers=[f"{seed_w_ip}:5483"], relay_service_enabled=True, segment="west")
            seed_e = lab.start_resilience_daemon("seed_e", "seed_full", seed_e_ns, bind_address="0.0.0.0:5483", bootstrap_peers=[f"{seed_w_ip}:5483"], relay_service_enabled=True, gossip_relay=True, segment="east")
            prc_a = lab.start_resilience_daemon("prc_a", "leaf_prc", prc_a_ns, bind_address="0.0.0.0:5483", bootstrap_peers=boots, segment="west")
            prc_b = lab.start_resilience_daemon("prc_b", "leaf_prc", prc_b_ns, bind_address="0.0.0.0:5483", bootstrap_peers=boots, segment="east")
            sym_a = lab.start_resilience_daemon("sym_a", "leaf_sym", sym_a_ns, bind_address="0.0.0.0:5483", bootstrap_peers=boots, segment="west")
            sym_b = lab.start_resilience_daemon("sym_b", "leaf_sym", sym_b_ns, bind_address="0.0.0.0:5483", bootstrap_peers=boots, segment="east")
            all_nodes = [seed_w, rel_w, seed_e, prc_a, prc_b, sym_a, sym_b]

            topic = f"{NETWORK_ID_PREFIX}r0b.gossip"
            for n in all_nodes:
                n.api_req_raw("POST", "/subscribe", {"topic": topic})
            store_ids = self._setup_dual_kv_stores(seed_w, seed_e, all_nodes)

            def run_traffic_phase(phase_name: str, dur_s: float) -> tuple[float, float]:
                end_m = time.monotonic() + dur_s
                next_sample = time.monotonic()
                dm_ok = 0
                dm_tot = 0
                g_ok = 0
                g_tot = 0
                pairs = [(prc_a, prc_b), (prc_b, prc_a), (sym_a, sym_b), (sym_b, sym_a)]
                seq = 0
                while time.monotonic() < end_m and not self.stop_requested:
                    if time.monotonic() >= next_sample:
                        self.sample_telemetry(lab, phase_name)
                        next_sample = time.monotonic() + self.args.sample_interval_secs
                    s, r = pairs[seq % len(pairs)]
                    ok, lat, _ = self._send_dm_timed(s, r, f"r0b-{phase_name}-{seq}")
                    dm_tot += 1
                    if ok and lat <= 10.0:
                        dm_ok += 1
                    pub = all_nodes[seq % len(all_nodes)]
                    gc, _ = pub.api_req_raw("POST", "/publish", {"topic": topic, "payload": base64.b64encode(f"g-{seq}".encode()).decode()})
                    g_tot += 1
                    if gc == 200:
                        g_ok += 1
                    seq += 1
                    time.sleep(min(5.0, max(0.1, end_m - time.monotonic())))
                self.sample_telemetry(lab, phase_name)
                return (round(100.0 * dm_ok / max(1, dm_tot), 3), round(100.0 * g_ok / max(1, g_tot), 3))

            # Phase 1: R1-lite steady traffic
            w0 = self.schedule["windows"][0]
            self.record_event("phase_start", "r1_lite", "cluster", "start", w0)
            r1_dm_pct, r1_g_pct = run_traffic_phase("r1_lite", w0["duration_s"])
            self._capture_loaded_anchor(lab, "r1_lite")

            # Phase 2: R4 2 x 5 min symmetric partition/heal
            conv_times: list[float] = []
            kv_seq = 0
            for idx, win in enumerate(self.schedule["windows"][1:3], start=1):
                if self.stop_requested:
                    break
                cut_s = float(win["params"]["cut_s"])
                heal_s = float(win["params"]["heal_s"])
                self.record_event("partition_inject", f"r4_{idx}", "wan_bridge", "symmetric", {"cut_s": cut_s})
                lab.set_bridge_policy(partition="symmetric")
                split_end = time.monotonic() + cut_s
                for k in range(10):
                    kv_seq += 1
                    val = base64.b64encode(f"w-{idx}-{k}".encode()).decode()
                    seed_w.api_req_raw("PUT", f"/stores/{urllib.parse.quote(store_ids[0], safe='')}/k_w_{kv_seq}", {"value": val})
                    seed_e.api_req_raw("PUT", f"/stores/{urllib.parse.quote(store_ids[1], safe='')}/k_e_{kv_seq}", {"value": val})
                while time.monotonic() < split_end and not self.stop_requested:
                    self.sample_telemetry(lab, f"r4_{idx}_split")
                    time.sleep(min(self.args.sample_interval_secs, max(0.2, split_end - time.monotonic())))
                lab.set_bridge_policy(partition="none")
                self.record_event("partition_heal", f"r4_{idx}", "wan_bridge", "healed")
                conv_ok, conv_s = self._wait_kv_convergence(all_nodes, store_ids, min_keys=kv_seq * 2, timeout_s=max(60.0, heal_s))
                self.record_event("partition_converge", f"r4_{idx}", "cluster", "ok" if conv_ok else "timeout", {"secs": conv_s})
                if conv_ok:
                    conv_times.append(conv_s)

            # Rejoin calibration sample on prc_a
            rejoin_times: list[float] = []
            if not self.stop_requested:
                rejoin_s = prc_a.restart()
                rejoin_times.append(rejoin_s)
                self.record_event("rejoin_cal", "r0b", "prc_a", "ok", {"rejoin_s": rejoin_s})

            # Phase 3: R5a netem (80ms 25ms loss 2% 25% reorder 5% 50%)
            w3 = self.schedule["windows"][3]
            for dev in ("br_west", "br_east"):
                lab.set_netem_impaired(
                    segs["wan_bridge"], dev, delay_ms=80, jitter_ms=25, loss_pct=2.0, loss_corr_pct=25.0, reorder_pct=5.0, reorder_corr_pct=50.0
                )
            self.record_event("netem_inject", "r5a_netem", "wan_bridge", "active", w3["params"])
            r5a_dm_pct, r5a_g_pct = run_traffic_phase("r5a_netem", w3["duration_s"])
            for dev in ("br_west", "br_east"):
                lab.clear_netem(segs["wan_bridge"], dev)

            bw_clean = self._compute_role_bandwidth_mib_per_h(phase_prefix="r1_lite")
            bw_netem = self._compute_role_bandwidth_mib_per_h(phase_prefix="r5a_netem")
            baseline_doc = {
                "schema_version": 1,
                "created_utc": utc_now_iso(),
                "binary": str(self.binary),
                "duration_scale": self.args.duration_scale,
                "gossip_delivery_pct": r1_g_pct,
                "dm_ack_10s_pct": r1_dm_pct,
                "convergence_s": {
                    "p50": percentile(conv_times, 50.0),
                    "p95": percentile(conv_times, 95.0),
                    "max": max(conv_times) if conv_times else None,
                    "samples": conv_times,
                },
                "rejoin_s": {
                    "p50": percentile(rejoin_times, 50.0),
                    "p95": percentile(rejoin_times, 95.0),
                    "max": max(rejoin_times) if rejoin_times else None,
                    "samples": rejoin_times,
                },
                "bytes_per_node_per_hour": bw_clean,
                "netem_r5a": {
                    "gossip_delivery_pct": r5a_g_pct,
                    "dm_ack_10s_pct": r5a_dm_pct,
                    "bytes_per_node_per_hour": bw_netem,
                },
            }
            (self.out_dir / "baseline-0621.json").write_text(json.dumps(baseline_doc, indent=2) + "\n", encoding="utf-8")
            self.metrics.update(
                {
                    "r1_dm_pct": r1_dm_pct,
                    "r1_gossip_pct": r1_g_pct,
                    "r4_conv_p95_s": percentile(conv_times, 95.0),
                    "r5a_dm_pct": r5a_dm_pct,
                    "r5a_gossip_pct": r5a_g_pct,
                }
            )

    # ------------------------------------------------------------------
    # Scenario R2: Relay Lifecycle (2 h VM Soak)
    # ------------------------------------------------------------------

    def _run_migration_iteration(
        self,
        lab: ResilienceNetnsLab,
        wan_ns: str,
        wan_a: str,
        wan_b: str,
        da: ResilienceDaemon,
        db: ResilienceDaemon,
        relays: list[ResilienceDaemon],
        tag: str,
    ) -> dict[str, Any]:
        """Run one Cycle A iteration: block -> relayed -> unblock -> 0x50C6 -> re-block -> 0x50C7 -> optional Stage 4."""

        def set_block(blocked: bool) -> None:
            action = "drop" if blocked else "accept"
            lbl = "direct_block" if blocked else "direct_allow"
            lab.apply_nft(
                wan_ns,
                textwrap.dedent(
                    f"""\
                    flush ruleset
                    table ip r2_gate {{
                        chain forward {{
                            type filter hook forward priority 0; policy accept;
                            ip saddr {wan_a} ip daddr {wan_b} counter {action} comment "{lbl}_ab"
                            ip saddr {wan_b} ip daddr {wan_a} counter {action} comment "{lbl}_ba"
                        }}
                    }}
                    """
                ),
            )

        def combined_rel_bytes() -> int:
            return sum(int(r.diag().get("relay", {}).get("bytes_forwarded", 0) or 0) for r in relays if not r.offline and r.proc.poll() is None)

        set_block(True)
        last_trig = time.monotonic()
        da.api_req_raw("POST", "/agents/connect", {"agent_id": db.agent_id}, timeout=25.0)
        NAT.wait_until(
            lambda: NAT.peer_transport_generation(da.diag(), db.machine_id) is not None,
            30.0,
            desc=f"{tag} relayed connection",
        )
        rel_before = combined_rel_bytes()
        NAT.assert_dm_raw_quic(da.send_dm(db.agent_id, f"{tag}-s1-ab-" + ("R" * 512)), f"{tag} S1 A->B")
        NAT.assert_dm_raw_quic(db.send_dm(da.agent_id, f"{tag}-s1-ba-" + ("R" * 512)), f"{tag} S1 B->A")
        if combined_rel_bytes() - rel_before <= 0:
            raise AssertionFailure(f"{tag} Stage 1 relay forwarded 0 bytes")
        gen_before = NAT.peer_transport_generation(da.diag(), db.machine_id)
        NAT.wait_x3_stale_handshakes_expired(last_trig, log_paths=[da.log_path, db.log_path])

        # Stage 2: unblock -> 0x50C6 direct upgrade
        mig_a0 = int(da.diag().get("migration", {}).get("successful") or 0)
        mig_b0 = int(db.diag().get("migration", {}).get("successful") or 0)
        set_block(False)

        def migrated_advanced() -> str | None:
            if int(da.diag().get("migration", {}).get("successful") or 0) > mig_a0:
                return "a"
            if int(db.diag().get("migration", {}).get("successful") or 0) > mig_b0:
                return "b"
            return NAT.migration_successful_side(da.diag(), db.diag())

        migrated_side = NAT.wait_until(migrated_advanced, 35.0, interval_s=0.5, desc=f"{tag} 0x50C6 direct upgrade")
        migrated_at = time.monotonic()
        wan_pre = lab.dump_nft(wan_ns)
        ab0, abb0 = NAT.parse_nft_counter(wan_pre, "direct_allow_ab")
        ba0, bab0 = NAT.parse_nft_counter(wan_pre, "direct_allow_ba")
        rel_s2_0 = combined_rel_bytes()
        NAT.assert_dm_raw_quic(da.send_dm(db.agent_id, f"{tag}-s2-ab-" + ("D" * 1500)), f"{tag} S2 A->B")
        NAT.assert_dm_raw_quic(db.send_dm(da.agent_id, f"{tag}-s2-ba-" + ("D" * 1500)), f"{tag} S2 B->A")
        wan_post = lab.dump_nft(wan_ns)
        _, abb1 = NAT.parse_nft_counter(wan_post, "direct_allow_ab")
        _, bab1 = NAT.parse_nft_counter(wan_post, "direct_allow_ba")
        direct_bytes = (abb1 - abb0) + (bab1 - bab0)
        rel_s2_delta = combined_rel_bytes() - rel_s2_0
        if direct_bytes <= rel_s2_delta:
            raise AssertionFailure(f"{tag} Stage 2 not direct-dominant: direct={direct_bytes}, relay={rel_s2_delta}")
        gen_mid = NAT.peer_transport_generation(da.diag(), db.machine_id)
        NAT.assert_generation_preserved(gen_before, gen_mid, f"{tag} Stage 2")

        # Stage 3: re-block -> 0x50C7 standby failover
        NAT.wait_x3_standby_armed(migrated_at)
        set_block(True)
        rel_s3_0 = combined_rel_bytes()
        fo_latencies: list[float] = []
        first_s, second_s = NAT.stage3_failover_order(migrated_side)
        by_side = {"a": (da, db), "b": (db, da)}
        for i in range(1, 4):
            for s in (first_s, second_s):
                snd, rcv = by_side[s]
                t_dm = time.monotonic()
                resp = snd.send_dm(rcv.agent_id, f"{tag}-s3-{s}-{i}-" + ("F" * 768), raw_ack_ms=6000)
                fo_latencies.append(round(time.monotonic() - t_dm, 3))
                NAT.assert_dm_raw_quic(resp, f"{tag} S3 failover #{i}")
        if combined_rel_bytes() - rel_s3_0 <= 0:
            raise AssertionFailure(f"{tag} Stage 3 standby relay forwarded 0 bytes")
        gen_after = NAT.peer_transport_generation(da.diag(), db.machine_id)
        NAT.assert_generation_preserved(gen_before, gen_after, f"{tag} Stage 3")

        # Stage 4: re-migrate to direct after 0x50C7 rollback (ant-quic >= 0.37.4 only)
        if self.stage4_ok:
            mig_a3 = int(da.diag().get("migration", {}).get("successful") or 0)
            mig_b3 = int(db.diag().get("migration", {}).get("successful") or 0)
            set_block(False)
            NAT.wait_until(
                lambda: int(da.diag().get("migration", {}).get("successful") or 0) > mig_a3
                or int(db.diag().get("migration", {}).get("successful") or 0) > mig_b3,
                40.0,
                interval_s=0.5,
                desc=f"{tag} Stage 4 re-migration",
            )
            gen_s4 = NAT.peer_transport_generation(da.diag(), db.machine_id)
            NAT.assert_generation_preserved(gen_before, gen_s4, f"{tag} Stage 4")
            stage4_res = "PASS"
        else:
            stage4_res = "SKIP"
            self.record_event("stage4_skip", tag, "cycle_a", "SKIP", self.stage4_reason)

        return {
            "generation_preserved": True,
            "failover_latencies_s": fo_latencies,
            "stage4": stage4_res,
        }

    def _run_r2(self) -> None:
        with ResilienceNetnsLab("r2", self.binary, self.out_dir, data_root=self.args.data_root) as lab:
            self._active_lab = lab
            wan = lab.add_ns("wan")
            lab.enable_forwarding(wan, ipv4=True, ipv6=False)
            lab.wan_core_namespaces.add(wan)

            rel1_ns, rel1_ip, _ = lab.add_wan_host(wan, "rel1", 3, mtu=1280)
            rel2_ns, rel2_ip, _ = lab.add_wan_host(wan, "rel2", 7, mtu=1280)
            relay_ips = (rel1_ip, rel2_ip)
            _, pa_ns, wan_a, _ = lab.add_nat_peer_slot(wan, "a", "port_restricted", 4, 1, allow_relay_dnat=True, relay_ips=relay_ips, mtu=1280, netem=True)
            _, pb_ns, wan_b, _ = lab.add_nat_peer_slot(wan, "b", "port_restricted", 5, 2, allow_relay_dnat=True, relay_ips=relay_ips, mtu=1280, netem=True)
            verify_lab_isolation(lab.namespaces, wan_core_namespaces=lab.wan_core_namespaces)
            self.isolation_verified = True

            rel1 = lab.start_resilience_daemon("rel1", "relay", rel1_ns, bind_address="0.0.0.0:5483", bootstrap_peers=[], relay_service_enabled=True)
            rel2 = lab.start_resilience_daemon("rel2", "relay", rel2_ns, bind_address="0.0.0.0:5483", bootstrap_peers=[f"{rel1_ip}:5483"], relay_service_enabled=True)
            boots = [f"{rel1_ip}:5483", f"{rel2_ip}:5483"]
            da = lab.start_resilience_daemon("peer_a", "leaf_prc", pa_ns, bind_address="0.0.0.0:5483", bootstrap_peers=boots, sentinel=True)
            db = lab.start_resilience_daemon("peer_b", "leaf_prc", pb_ns, bind_address="0.0.0.0:5483", bootstrap_peers=boots, sentinel=True)
            NAT._wait_external_addr(da, wan_a)
            NAT._wait_external_addr(db, wan_b)
            NAT._wait_gossip_discover(da, db, timeout_s=35.0, required_addr_prefix=f"{wan_b}:")
            NAT._wait_gossip_discover(db, da, timeout_s=20.0, required_addr_prefix=f"{wan_a}:")
            self.sample_telemetry(lab, "r2_init")
            self._capture_loaded_anchor(lab, "r2_init")

            # Background 1 DM/s thread during active windows
            bg_stop = threading.Event()
            bg_stats = {"ok": 0, "tot": 0, "cycle_b_ok": 0, "cycle_b_tot": 0, "phase": "cycle_a"}

            def _dm_loop() -> None:
                seq = 0
                while not bg_stop.is_set() and not self.stop_requested:
                    seq += 1
                    try:
                        ok, _, _ = self._send_dm_timed(da, db, f"r2-bg-{seq}", ack_ms=5000)
                    except Exception:
                        ok = False
                    bg_stats["tot"] += 1
                    if ok:
                        bg_stats["ok"] += 1
                    if bg_stats["phase"] == "cycle_b":
                        bg_stats["cycle_b_tot"] += 1
                        if ok:
                            bg_stats["cycle_b_ok"] += 1
                    bg_stop.wait(1.0)

            bg_thr = threading.Thread(target=_dm_loop, name="r2-dm-1hz", daemon=True)
            bg_thr.start()

            # Cycle A x12
            ca_pass = 0
            ca_prod_fail = 0
            ca_infra_reruns = 0
            ca_gen_ok = True
            fo_lats: list[float] = []
            s4_statuses: list[str] = []
            ca_wins = [w for w in self.schedule["windows"] if w["kind"] == "r2_cycle_a"]
            for w in ca_wins:
                if self.stop_requested:
                    break
                for attempt in range(2):
                    try:
                        res = self._run_migration_iteration(lab, wan, wan_a, wan_b, da, db, [rel1, rel2], w["name"])
                        ca_pass += 1
                        fo_lats.extend(res["failover_latencies_s"])
                        s4_statuses.append(res["stage4"])
                        self.record_event("cycle_a", w["name"], "peer_a<->peer_b", "PASS", res)
                        break
                    except InfraError as exc:
                        if attempt == 0 and ca_infra_reruns < 1:
                            ca_infra_reruns += 1
                            self.record_event("cycle_a_rerun", w["name"], "peer_a<->peer_b", "INFRA_RERUN", str(exc))
                            continue
                        ca_prod_fail += 1
                        ca_gen_ok = False
                        self.record_event("cycle_a", w["name"], "peer_a<->peer_b", "FAIL", str(exc))
                        break
                    except AssertionFailure as exc:
                        ca_prod_fail += 1
                        ca_gen_ok = False
                        self.record_event("cycle_a", w["name"], "peer_a<->peer_b", "FAIL", str(exc))
                        break
                self.sample_telemetry(lab, w["name"])

            # Cycle B x6 (3x SIGKILL rel1, 3x nft blackhole w_rel1)
            # Ensure direct path is blocked even if Stage 4 unblocked it at the end of Cycle A.
            lab.set_bridge_policy(direct_block_pair=(wan_a, wan_b))
            bg_stats["phase"] = "cycle_b"
            cb_pass = 0
            cb_times: list[float] = []
            cb_wins = [w for w in self.schedule["windows"] if w["kind"] == "r2_cycle_b"]
            for w in cb_wins:
                if self.stop_requested:
                    break
                mode = w["params"]["fault_mode"]
                self.record_event("cycle_b_inject", w["name"], "rel1", mode)
                t_fault = time.monotonic()
                if mode == "sigkill":
                    rel1.kill_sigkill()
                else:
                    lab.set_bridge_policy(direct_block_pair=(wan_a, wan_b), blackhole_ip=rel1_ip)
                try:
                    def _rel2_ok() -> bool:
                        ok, _, _ = self._send_dm_timed(da, db, f"{w['name']}-probe", ack_ms=4000)
                        return ok

                    NAT.wait_until(_rel2_ok, 25.0, interval_s=0.5, desc=f"{w['name']} failover to rel2")
                    fo_s = round(time.monotonic() - t_fault, 3)
                    cb_times.append(fo_s)
                    if fo_s <= 20.0:
                        cb_pass += 1
                    self.record_event("cycle_b_failover", w["name"], "rel2", "PASS" if fo_s <= 20.0 else "SLOW", {"failover_s": fo_s})
                except AssertionFailure as exc:
                    self.record_event("cycle_b_failover", w["name"], "rel2", "FAIL", str(exc))
                finally:
                    if mode == "sigkill":
                        rel1.restart()
                    else:
                        lab.set_bridge_policy(direct_block_pair=(wan_a, wan_b))
                self.sample_telemetry(lab, w["name"])

            bg_stop.set()
            bg_thr.join(timeout=5.0)

        # Cycle C x6: PeerRelay 0x11 with MASQUE disabled (separate clean sub-lab)
        pr_ok, pr_reason = self._probe_peer_relay_support()
        if not pr_ok:
            cc_status, cc_detail = "SKIP", pr_reason
            self.record_event("cycle_c_skip", "r2_cycle_c", "peer_relay", "SKIP", pr_reason)
        else:
            cc_status, cc_detail = self._run_r2_cycle_c()

        max_fd, max_thr, max_rss, slope = self._compute_resource_drifts()
        bw_roles = self._compute_role_bandwidth_mib_per_h()
        self.metrics.update(
            {
                "cycle_a_passed": ca_pass,
                "cycle_a_total": len(ca_wins),
                "cycle_a_product_failures": ca_prod_fail,
                "cycle_a_infra_reruns": ca_infra_reruns,
                "cycle_a_generation_preserved": ca_gen_ok,
                "cycle_a_failover_p95_s": percentile(fo_lats, 95.0),
                "cycle_a_stage4_status": ("PASS" if all(s == "PASS" for s in s4_statuses) else "FAIL") if self.stage4_ok else "SKIP",
                "cycle_a_stage4_detail": self.stage4_reason,
                "cycle_b_passed": cb_pass,
                "cycle_b_total": len(cb_wins),
                "cycle_b_failover_max_s": max(cb_times) if cb_times else None,
                "cycle_b_dm_pct": round(100.0 * bg_stats["cycle_b_ok"] / max(1, bg_stats["cycle_b_tot"]), 3),
                "cycle_c_status": cc_status,
                "cycle_c_detail": cc_detail,
                "max_fd_drift_pct": max_fd,
                "max_thread_drift_pct": max_thr,
                "max_rss_mb": max_rss,
                "rss_slope_mb_per_h": slope,
                "bandwidth_mib_per_node_h": statistics.fmean(bw_roles.values()) if bw_roles else None,
            }
        )

    def _run_r2_cycle_c(self) -> tuple[str, str]:
        cc_wins = [w for w in self.schedule["windows"] if w["kind"] == "r2_cycle_c"]
        passed = 0
        with ResilienceNetnsLab("r2c", self.binary, self.out_dir, data_root=self.args.data_root) as lab:
            self._active_lab = lab
            wan = lab.add_ns("wan")
            lab.enable_forwarding(wan, ipv4=True, ipv6=False)
            lab.wan_core_namespaces.add(wan)
            ch_ns, ch_ip, _ = lab.add_wan_host(wan, "charlie", 8)
            _, pa_ns, wan_a, _ = lab.add_nat_peer_slot(wan, "ca", "port_restricted", 4, 1, allow_relay_dnat=False)
            _, pb_ns, wan_b, _ = lab.add_nat_peer_slot(wan, "cb", "port_restricted", 5, 2, allow_relay_dnat=False)
            verify_lab_isolation(lab.namespaces, wan_core_namespaces=lab.wan_core_namespaces)

            charlie = lab.start_resilience_daemon(
                "charlie", "peer_relay", ch_ns, bind_address="0.0.0.0:5483", bootstrap_peers=[],
                relay_service_enabled=False,
                peer_relay={"enabled": True, "require_contact_to_relay": False, "fail_threshold": 3, "candidates": []},
            )
            pr_cfg = {"enabled": True, "require_contact_to_relay": False, "fail_threshold": 3, "candidates": [charlie.agent_id]}
            da = lab.start_resilience_daemon("pr_a", "leaf_pr", pa_ns, bind_address="0.0.0.0:5483", bootstrap_peers=[f"{ch_ip}:5483"], relay_service_enabled=False, peer_relay=pr_cfg)
            db = lab.start_resilience_daemon("pr_b", "leaf_pr", pb_ns, bind_address="0.0.0.0:5483", bootstrap_peers=[f"{ch_ip}:5483"], relay_service_enabled=False, peer_relay=pr_cfg)
            NAT._wait_gossip_discover(da, db, timeout_s=60.0)
            NAT._wait_gossip_discover(db, da, timeout_s=60.0)

            for w in cc_wins:
                if self.stop_requested:
                    break
                lab.set_bridge_policy(direct_block_pair=(wan_a, wan_b))
                relayed_ok = False
                for attempt in range(1, 6):
                    ok, _, path = self._send_dm_timed(da, db, f"{w['name']}-pr-{attempt}", ack_ms=4000)
                    if ok and path == "relayed":
                        relayed_ok = True
                        break
                lab.set_bridge_policy()
                da.api_req_raw("POST", "/agents/connect", {"agent_id": db.agent_id}, timeout=30.0)
                dir_ok, _, _ = self._send_dm_timed(da, db, f"{w['name']}-direct", ack_ms=5000)
                if relayed_ok and dir_ok:
                    passed += 1
                self.record_event("cycle_c", w["name"], "peer_relay", "PASS" if (relayed_ok and dir_ok) else "FAIL", {"relayed": relayed_ok, "direct": dir_ok})
                self.sample_telemetry(lab, w["name"])
        return ("PASS" if passed == len(cc_wins) else "FAIL"), f"{passed}/{len(cc_wins)} PeerRelay 0x11 cycles ok"

    # ------------------------------------------------------------------
    # Scenario R6: Combined Chaos Endurance (1 h Warm-up + 6 x 2 h Cycles)
    # ------------------------------------------------------------------

    def _run_r6(self) -> None:
        with ResilienceNetnsLab("r6", self.binary, self.out_dir, data_root=self.args.data_root) as lab:
            self._active_lab = lab
            segs = lab.build_two_segment_wan(mtu=1500)
            wan_w, wan_br, wan_e = segs["wan_west"], segs["wan_bridge"], segs["wan_east"]

            # Core (6 nodes): 2 seed_full, 2 auto_promote, 2 explicit dual-stack MASQUE relays
            sw_ns, sw_ip, _ = lab.add_wan_host(wan_w, "seed_w", 10)
            cw_ns, cw_ip, _ = lab.add_wan_host(wan_w, "comm1", 11)
            r1_ns, r1_ip, _ = lab.add_wan_host(wan_w, "rel1", 12, enable_v6=True, v6_hemi="10")
            se_ns, se_ip, _ = lab.add_wan_host(wan_e, "seed_e", 130)
            ce_ns, ce_ip, _ = lab.add_wan_host(wan_e, "comm2", 131)
            r2_ns, r2_ip, r2_v6 = lab.add_wan_host(wan_e, "rel2", 132, enable_v6=True, v6_hemi="80")

            relay_ips = (r1_ip, r2_ip)
            edge_target = max(0, self.args.nodes - 6)
            edge_specs: list[tuple[str, str, str, str, int, int, bool]] = []
            # (name, role, segment, nat_mode, wan_oct, lan_oct, sentinel)
            default_edges = [
                ("prc_sent_1", "leaf_prc", "west", "port_restricted", 20, 1, True),
                ("prc_sent_2", "leaf_prc", "east", "port_restricted", 140, 2, True),
                ("sym_sent_1", "leaf_sym", "west", "random_edm", 21, 3, True),
                ("sym_sent_2", "leaf_sym", "east", "random_edm", 141, 4, True),
                ("prc_churn_1", "leaf_prc", "west", "port_restricted", 22, 5, False),
                ("prc_churn_2", "leaf_prc", "east", "port_restricted", 142, 6, False),
                ("sym_churn_1", "leaf_sym", "west", "random_edm", 23, 7, False),
                ("sym_churn_2", "leaf_sym", "east", "random_edm", 143, 8, False),
                ("v6_leaf", "leaf_v6", "east", "v6_only", 144, 9, False),
                ("pr_leaf", "leaf_pr", "west", "port_restricted", 24, 10, False),
            ]
            for i in range(edge_target):
                if i < len(default_edges):
                    edge_specs.append(default_edges[i])
                else:
                    seg = "west" if i % 2 == 0 else "east"
                    wo = (25 + i) if seg == "west" else (145 + i)
                    edge_specs.append((f"extra_leaf_{i}", "leaf_prc", seg, "port_restricted", wo, 11 + i, False))

            edge_ns_map: dict[str, tuple[str, str]] = {}
            for name, role, seg, mode, wo, lo, _ in edge_specs:
                wns = wan_w if seg == "west" else wan_e
                if mode == "v6_only":
                    ns, _, v6 = lab.add_wan_host(wns, name, wo, v6_only=True, v6_hemi="80")
                    edge_ns_map[name] = (ns, v6 or "")
                else:
                    _, pns, wip, _ = lab.add_nat_peer_slot(
                        wns, name, mode, wo, lo, allow_relay_dnat=(role == "leaf_prc"), relay_ips=relay_ips
                    )
                    edge_ns_map[name] = (pns, wip)

            verify_lab_isolation(lab.namespaces, wan_core_namespaces=lab.wan_core_namespaces)
            self.isolation_verified = True

            boots_w = [f"{sw_ip}:5483", f"{r1_ip}:5483", f"{se_ip}:5483", f"{r2_ip}:5483"]
            seed_w = lab.start_resilience_daemon("seed_w", "seed_full", sw_ns, bind_address="0.0.0.0:5483", bootstrap_peers=[], relay_service_enabled=True, gossip_relay=True, segment="west")
            seed_e = lab.start_resilience_daemon("seed_e", "seed_full", se_ns, bind_address="0.0.0.0:5483", bootstrap_peers=[f"{sw_ip}:5483"], relay_service_enabled=True, gossip_relay=True, segment="east")
            comm1 = lab.start_resilience_daemon("comm1", "auto_promote", cw_ns, bind_address="0.0.0.0:5483", bootstrap_peers=boots_w, relay_service_enabled=None, segment="west")
            comm2 = lab.start_resilience_daemon("comm2", "auto_promote", ce_ns, bind_address="0.0.0.0:5483", bootstrap_peers=boots_w, relay_service_enabled=None, segment="east")
            rel1 = lab.start_resilience_daemon("rel1", "relay", r1_ns, bind_address="[::]:5483", bootstrap_peers=[f"{sw_ip}:5483"], relay_service_enabled=True, segment="west")
            rel2 = lab.start_resilience_daemon("rel2", "relay", r2_ns, bind_address="[::]:5483", bootstrap_peers=[f"{se_ip}:5483", f"{r1_ip}:5483"], relay_service_enabled=True, segment="east")

            edge_daemons: dict[str, ResilienceDaemon] = {}
            for name, role, seg, mode, _, _, sent in edge_specs:
                pns, _ = edge_ns_map[name]
                if mode == "v6_only":
                    edge_daemons[name] = lab.start_resilience_daemon(
                        name, role, pns, bind_address="[::]:5483", bootstrap_peers=[f"[{r2_v6}]:5483"], segment=seg
                    )
                else:
                    edge_daemons[name] = lab.start_resilience_daemon(
                        name, role, pns, bind_address="0.0.0.0:5483", bootstrap_peers=boots_w, sentinel=sent, segment=seg
                    )

            all_nodes: list[ResilienceDaemon] = [seed_w, seed_e, comm1, comm2, rel1, rel2] + list(edge_daemons.values())
            sentinels = [d for d in all_nodes if d.sentinel] or [seed_w, seed_e]
            churn_leaves = [d for d in edge_daemons.values() if not d.sentinel and d.role != "leaf_v6"]

            topic = f"{NETWORK_ID_PREFIX}r6.gossip"
            for n in all_nodes:
                n.api_req_raw("POST", "/subscribe", {"topic": topic})
            store_ids = self._setup_dual_kv_stores(seed_w, seed_e, all_nodes)

            # Optional k6 against first sentinel
            if self.args.k6 and self.args.k6.is_file():
                k6_script = Path(__file__).resolve().parents[2] / "tests" / "load" / "mixed_workload.js"
                if k6_script.is_file():
                    self._k6_proc = subprocess.Popen(
                        ["ip", "netns", "exec", sentinels[0].ns, str(self.args.k6), "run", "--vus", "2", "--duration", f"{int(self.schedule['total_duration_s'])}s", str(k6_script)],
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    )
                    self.record_event("k6_start", "warmup", sentinels[0].name, "started", str(k6_script))

            # Metrics accumulators
            clean_g = [0, 0]
            clean_d = [0, 0]
            all_g = [0, 0]
            all_d = [0, 0]
            outbox_ok = 0
            outbox_tot = 0
            part_ok = 0
            part_tot = 0
            part_times: list[float] = []
            mig_ok = 0
            mig_tot = 0
            rk_ok = 0
            rk_tot = 0
            rk_times: list[float] = []
            pm_ok = 0
            pm_tot = 0
            pm_times: list[float] = []
            kv_seq = 0

            def set_baseline_netem() -> None:
                for dev in ("br_west", "br_east"):
                    lab.set_netem_impaired(wan_br, dev, delay_ms=25, jitter_ms=5, loss_pct=0.5)

            def drive_loaded_window(phase: str, dur_s: float, *, is_clean: bool = False) -> None:
                end_m = time.monotonic() + dur_s
                next_s = time.monotonic()
                seq = 0
                while time.monotonic() < end_m and not self.stop_requested:
                    if time.monotonic() >= next_s:
                        self.sample_telemetry(lab, phase)
                        next_s = time.monotonic() + self.args.sample_interval_secs
                    online = [d for d in all_nodes if not d.offline]
                    if len(online) >= 2:
                        snd = online[seq % len(online)]
                        rcv = online[(seq + 1) % len(online)]
                        ok, lat, _ = self._send_dm_timed(snd, rcv, f"r6-{phase}-{seq}")
                        all_d[1] += 1
                        if ok and lat <= 10.0:
                            all_d[0] += 1
                        if is_clean:
                            clean_d[1] += 1
                            if ok and lat <= 10.0:
                                clean_d[0] += 1
                        gc, _ = snd.api_req_raw("POST", "/publish", {"topic": topic, "payload": base64.b64encode(f"g-{phase}-{seq}".encode()).decode()})
                        all_g[1] += 1
                        if gc == 200:
                            all_g[0] += 1
                        if is_clean:
                            clean_g[1] += 1
                            if gc == 200:
                                clean_g[0] += 1
                    seq += 1
                    time.sleep(min(5.0, max(0.1, end_m - time.monotonic())))
                self.sample_telemetry(lab, phase)

            set_baseline_netem()

            for win in self.schedule["windows"]:
                if self.stop_requested:
                    break
                kind = win["kind"]
                wname = win["name"]
                dur_s = float(win["duration_s"])
                self.record_event("window_start", wname, kind, "start", win["params"])

                if kind == "r6_warmup":
                    drive_loaded_window("warmup", dur_s)
                    self._capture_loaded_anchor(lab, "warmup")
                elif kind == "r6_clean":
                    set_baseline_netem()
                    lab.set_bridge_policy()
                    lab.set_bridge_mtu(1500)
                    drive_loaded_window(wname, dur_s, is_clean=True)
                elif kind == "r6_relay_migration":
                    mig_tot += 1
                    p1 = edge_daemons.get("prc_sent_1")
                    p2 = edge_daemons.get("prc_sent_2")
                    if p1 and p2:
                        w1_ip = edge_ns_map["prc_sent_1"][1]
                        w2_ip = edge_ns_map["prc_sent_2"][1]
                        try:
                            self._run_migration_iteration(lab, wan_br, w1_ip, w2_ip, p1, p2, [rel1, rel2], wname)
                            mig_ok += 1
                        except (AssertionFailure, InfraError) as exc:
                            self.record_event("r6_migration", wname, "prc_sent", "FAIL", str(exc))
                        lab.set_bridge_policy()
                    self.sample_telemetry(lab, wname)
                elif kind == "r6_rel1_sigkill":
                    rk_tot += 1
                    t_kill = time.monotonic()
                    rel1.kill_sigkill()
                    self.record_event("rel1_sigkill", wname, "rel1", "killed")
                    p1 = edge_daemons.get("sym_sent_1", seed_w)
                    p2 = edge_daemons.get("sym_sent_2", seed_e)
                    try:
                        NAT.wait_until(lambda: self._send_dm_timed(p1, p2, f"{wname}-fo", ack_ms=4000)[0], 25.0, interval_s=0.5, desc="rel1 failover")
                        fo_s = round(time.monotonic() - t_kill, 3)
                        rk_times.append(fo_s)
                        if fo_s <= 20.0:
                            rk_ok += 1
                    except AssertionFailure as exc:
                        self.record_event("rel1_failover", wname, "rel2", "FAIL", str(exc))
                    rem = max(0.0, float(win["params"]["restart_after_s"]) - (time.monotonic() - t_kill))
                    if rem > 0:
                        drive_loaded_window(wname, rem)
                    rel1.restart()
                    if rel1.agent_id != rel1.initial_agent_id:
                        self.agent_id_drifts.append({"node": rel1.name})
                    self.record_event("rel1_restart", wname, "rel1", "restarted")
                elif kind == "r6_partition":
                    part_tot += 1
                    cut_mode = str(win["params"]["cut_mode"])
                    cut_s = float(win["params"]["cut_s"])
                    heal_s = float(win["params"]["heal_s"])
                    lab.set_bridge_policy(partition=cut_mode)
                    self.record_event("partition_inject", wname, "wan_bridge", cut_mode)
                    for k in range(5):
                        kv_seq += 1
                        val = base64.b64encode(f"{wname}-{k}".encode()).decode()
                        seed_w.api_req_raw("PUT", f"/stores/{urllib.parse.quote(store_ids[0], safe='')}/r6w_{kv_seq}", {"value": val})
                        seed_e.api_req_raw("PUT", f"/stores/{urllib.parse.quote(store_ids[1], safe='')}/r6e_{kv_seq}", {"value": val})
                    # Enqueue cross-half outbox DM
                    lid = f"r6-ob-{wname}"
                    outbox_tot += 1
                    seed_w.api_req_raw(
                        "POST", "/direct/send",
                        {
                            "agent_id": seed_e.agent_id,
                            "payload": base64.b64encode(lid.encode()).decode(),
                            "logical_id": lid,
                            "deliver_until_ms": int((time.time() + 1500) * 1000),
                        },
                    )
                    drive_loaded_window(f"{wname}_cut", cut_s)
                    lab.set_bridge_policy(partition="none")
                    self.record_event("partition_heal", wname, "wan_bridge", "healed")
                    c_ok, c_s = self._wait_kv_convergence(all_nodes, store_ids, min_keys=kv_seq * 2, timeout_s=max(60.0, heal_s))
                    if c_ok:
                        part_ok += 1
                        part_times.append(c_s)
                    # Poll outbox receipt up to 15 s for post-heal settlement
                    q = urllib.parse.urlencode({"agent_id": seed_e.agent_id})
                    ob_deadline = time.monotonic() + 15.0
                    while time.monotonic() < ob_deadline and not self.stop_requested:
                        rc_code, rc_body = seed_w.api_req_raw("GET", f"/direct/receipts/{lid}?{q}", timeout=6.0)
                        if rc_code == 200 and rc_body.get("status") in ("delivered", "delivered_late"):
                            outbox_ok += 1
                            break
                        time.sleep(1.0)
                    self.record_event("partition_result", wname, "cluster", "ok" if c_ok else "timeout", {"secs": c_s})
                elif kind == "r6_impaired_pmtu":
                    pm_tot += 1
                    p = win["params"]
                    for dev in ("br_west", "br_east"):
                        lab.set_netem_impaired(
                            wan_br, dev,
                            delay_ms=p["delay_ms"], jitter_ms=p["jitter_ms"],
                            loss_pct=p["loss_pct"], loss_corr_pct=p["loss_corr_pct"],
                            reorder_pct=p["reorder_pct"], reorder_corr_pct=p["reorder_corr_pct"],
                        )
                    lab.set_bridge_mtu(int(p["bridge_mtu"]))
                    lab.set_bridge_policy(drop_pmtu_icmp=True)
                    self.record_event("pmtu_blackhole_inject", wname, "wan_bridge", "active", p)
                    t_pm = time.monotonic()
                    p1, p2 = sentinels[0], sentinels[-1]

                    def _pmtu_stepped_down() -> bool:
                        self._send_dm_timed(p1, p2, "P" * 4096, ack_ms=5000)
                        for row in p1.diag().get("per_peer_transport", []):
                            if row.get("peer_id") == p2.machine_id and row.get("connected"):
                                mtu = row.get("current_mtu")
                                if mtu is not None and 1200 <= int(mtu) <= int(p["bridge_mtu"]):
                                    return True
                        return False

                    try:
                        NAT.wait_until(_pmtu_stepped_down, 35.0, interval_s=1.0, desc="DPLPMTUD step-down")
                        pm_s = round(time.monotonic() - t_pm, 3)
                        pm_times.append(pm_s)
                        if pm_s <= 30.0:
                            pm_ok += 1
                    except AssertionFailure as exc:
                        self.record_event("pmtu_blackhole", wname, "wan_bridge", "FAIL", str(exc))
                    drive_loaded_window(wname, max(1.0, dur_s - (time.monotonic() - t_pm)))
                    lab.set_bridge_mtu(1500)
                    lab.set_bridge_policy()
                    set_baseline_netem()
                    self.record_event("pmtu_blackhole_clear", wname, "wan_bridge", "cleared")
                elif kind == "r6_rolling_churn":
                    end_m = time.monotonic() + dur_s
                    for idx, leaf in enumerate(churn_leaves):
                        if time.monotonic() >= end_m or self.stop_requested:
                            break
                        if idx % 2 == 0:
                            leaf.kill_sigkill()
                            sig_lbl = "SIGKILL"
                        else:
                            leaf.stop_sigterm()
                            sig_lbl = "SIGTERM"
                        r_s = leaf.restart()
                        if leaf.agent_id != leaf.initial_agent_id:
                            self.agent_id_drifts.append({"node": leaf.name})
                        self.record_event("leaf_churn", wname, leaf.name, sig_lbl, {"rejoin_s": r_s})
                    # 1 core restart per cycle
                    core_target = comm1 if win["cycle"] % 2 == 1 else comm2
                    core_target.stop_sigterm()
                    core_target.restart()
                    if core_target.agent_id != core_target.initial_agent_id:
                        self.agent_id_drifts.append({"node": core_target.name})
                    # 2 ephemeral peers per cycle (throwaway identity + immediate namespace teardown)
                    for ei in range(2):
                        if self.stop_requested:
                            break
                        ep_name = f"eph_c{win['cycle']}_{ei}"
                        ep_ns, _, _ = lab.add_wan_host(wan_w, ep_name, 90 + ei)
                        ep = lab.start_resilience_daemon(ep_name, "ephemeral", ep_ns, bind_address="0.0.0.0:5483", bootstrap_peers=boots_w, ephemeral=True)
                        ep.api_req_raw("POST", "/publish", {"topic": topic, "payload": base64.b64encode(ep_name.encode()).decode()})
                        ep.kill_sigkill()
                        NAT.sudo_cmd(["ip", "netns", "del", ep_ns], check=False)
                        NAT.sudo_cmd(["rm", "-rf", f"/etc/netns/{ep_ns}"], check=False)
                        if ep_ns in lab.namespaces:
                            lab.namespaces.remove(ep_ns)
                        self.record_event("ephemeral_churn", wname, ep_name, "SIGKILL")
                    rem = max(0.0, end_m - time.monotonic())
                    if rem > 0:
                        drive_loaded_window(wname, rem)
                elif kind == "r6_quiet_tail":
                    drive_loaded_window(wname, dur_s)

            if self._k6_proc is not None and self._k6_proc.poll() is None:
                self._k6_proc.terminate()

            # Compute sentinel trailing-4h anon slope & final / loaded_t60 ratio
            window_4h = 14400.0 * self.args.duration_scale
            anon_slopes: list[float] = []
            t60_ratios: list[float] = []
            for snode in sentinels:
                apts = [(p.elapsed_s, p.anon_mb) for p in self.samples if p.node == snode.name and p.phase != "warmup" and p.anon_mb is not None]
                sl = trailing_window_slope(apts, window_4h)
                if sl is not None:
                    anon_slopes.append(sl)
                rpts = [p.rss_mb for p in self.samples if p.node == snode.name and p.phase != "warmup" and p.rss_mb is not None]
                anchor_rss = self.t60_anchors.get(snode.name, {}).get("rss_mb")
                if rpts and anchor_rss and anchor_rss > 0:
                    t60_ratios.append(rpts[-1] / anchor_rss)

            churn_drifts: list[float] = []
            for cn in churn_leaves:
                by_gen: dict[int, list[float]] = {}
                for p in self.samples:
                    if p.node == cn.name and p.rss_mb is not None:
                        by_gen.setdefault(p.generation, []).append(p.rss_mb)
                g_bases = [by_gen[g][min(1, len(by_gen[g]) - 1)] for g in sorted(by_gen)]
                dr = churn_gen_drift_pct(g_bases)
                if dr is not None:
                    churn_drifts.append(dr)

            max_fd, max_thr, max_rss, _ = self._compute_resource_drifts()
            bw_clean = self._compute_role_bandwidth_mib_per_h(phase_suffix="_clean")
            self.metrics.update(
                {
                    "sentinel_max_trailing4h_anon_slope_mb_per_h": round(max(anon_slopes), 3) if anon_slopes else None,
                    "sentinel_max_final_over_t60": round(max(t60_ratios), 4) if t60_ratios else None,
                    "churn_max_gen_drift_pct": round(max(churn_drifts), 2) if churn_drifts else None,
                    "max_fd_drift_pct": max_fd,
                    "max_thread_drift_pct": max_thr,
                    "max_rss_mb": max_rss,
                    "clean_gossip_pct": round(100.0 * clean_g[0] / max(1, clean_g[1]), 3),
                    "clean_dm_pct": round(100.0 * clean_d[0] / max(1, clean_d[1]), 3),
                    "overall_gossip_pct": round(100.0 * all_g[0] / max(1, all_g[1]), 3),
                    "overall_dm_pct": round(100.0 * all_d[0] / max(1, all_d[1]), 3),
                    "outbox_settlement_pct": round(100.0 * outbox_ok / max(1, outbox_tot), 3) if outbox_tot else 100.0,
                    "partition_converged": part_ok,
                    "partition_total": part_tot,
                    "partition_conv_p95_s": percentile(part_times, 95.0),
                    "relay_migration_rate_pct": round(100.0 * mig_ok / max(1, mig_tot), 2),
                    "stage4_status": "PASS" if self.stage4_ok else "SKIP",
                    "rel1_kill_passed": rk_ok,
                    "rel1_kill_total": rk_tot,
                    "rel1_kill_max_s": max(rk_times) if rk_times else None,
                    "pmtu_recovered": pm_ok,
                    "pmtu_total": pm_tot,
                    "pmtu_recovery_max_s": max(pm_times) if pm_times else None,
                    "clean_bandwidth_mib_per_node_h": statistics.fmean(bw_clean.values()) if bw_clean else None,
                }
            )

    def run(self) -> int:
        self._install_signals()
        infra_err: str | None = None
        try:
            if self.scenario == "r0b":
                self._run_r0b()
            elif self.scenario == "r2":
                self._run_r2()
            elif self.scenario == "r6":
                self._run_r6()
        except InfraError as exc:
            infra_err = str(exc)
            self.abort_reason = self.abort_reason or f"InfraError: {exc}"
            self.record_event("infra_error", self.scenario, "runner", "INFRA_ERROR", infra_err)
        finally:
            self._tearing_down = True
            if self._k6_proc is not None and self._k6_proc.poll() is None:
                self._k6_proc.terminate()
            if self._active_lab is not None:
                try:
                    self.rotator.maybe_rotate([d.log_path for d in self._active_lab.daemons], force=True)
                except Exception:
                    pass
                self._active_lab.cleanup()
            self.end_utc = utc_now_iso()

        unallow = sum(1 for v in self.error_classes.values() if not v["allowed"])
        self.metrics.update(
            {
                "isolation_verified": self.isolation_verified,
                "unexpected_exits": len(self.unexpected_exits),
                "panic_lines": len(self.panic_lines),
                "sqlite_errors": len(self.sqlite_errors),
                "agent_id_drifts": len(self.agent_id_drifts),
                "unallowlisted_error_classes": unallow,
                "abort_reason": self.abort_reason,
            }
        )
        checks, overall = evaluate_gates(self.scenario, self.metrics, baseline=self.baseline)
        summary = {
            "schema_version": 1,
            "scenario": self.scenario,
            "overall": "INFRA_ERROR" if infra_err else overall,
            "start_utc": self.start_utc,
            "end_utc": self.end_utc,
            "wall_clock_s": self._elapsed_s(),
            "binary": str(self.binary),
            "duration_scale": self.args.duration_scale,
            "baseline_path": str(self.args.baseline) if self.args.baseline else None,
            "ant_quic_version": self.aq_ver,
            "ant_quic_source": self.aq_src,
            "stage4_remigration_supported": self.stage4_ok,
            "abort_reason": self.abort_reason,
            "infra_error": infra_err,
            "metrics": self.metrics,
            "checks": checks,
            "schedule": self.schedule,
        }
        (self.out_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        (self.out_dir / "RESULT.md").write_text(render_result_md(summary), encoding="utf-8")
        if infra_err:
            print(f"INFRA_ERROR: {infra_err}", file=sys.stderr)
            return 2
        return 0 if overall == "PASS" else 1


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="x0x multi-netns resilience soak orchestrator (r0b, r2, r6)")
    p.add_argument("scenario_pos", nargs="?", choices=("r0b", "r2", "r6"), help="Scenario subcommand (r0b, r2, r6)")
    p.add_argument("--scenario", choices=("r0b", "r2", "r6"), default=None, help="Scenario to run (r0b, r2, r6)")
    p.add_argument("--binary", type=Path, default=None, help="Path to x0xd binary")
    p.add_argument("--out", type=Path, default=Path("/tmp/x0x-resilience-out"), help="Output directory")
    p.add_argument("--baseline", type=Path, default=None, help="Optional baseline-0621.json path")
    p.add_argument("--duration-scale", type=float, default=1.0, help="Scale factor for all window durations (e.g. 0.05)")
    p.add_argument("--dry-run", action="store_true", help="Print the full timed schedule as JSON and exit (no root needed)")
    p.add_argument("--keep-going", action="store_true", help="Record hard blocks and continue instead of aborting")
    p.add_argument("--warmup-secs", type=float, default=3600.0, help="Warm-up seconds for r6 (default 3600)")
    p.add_argument("--cycles", type=int, default=6, help="Number of 2 h chaos cycles for r6 (default 6 = 12 h)")
    p.add_argument("--nodes", type=int, default=16, help="Total x0xd nodes for r6 (default 16)")
    p.add_argument("--k6", type=Path, default=None, help="Optional path to k6 binary (skipped if absent)")
    p.add_argument("--cargo-lock", type=Path, default=DEFAULT_CARGO_LOCK, help="Cargo.lock path for ant-quic version detection")
    p.add_argument("--data-root", type=Path, default=DEFAULT_DATA_ROOT, help="Ext4 root dir for daemon data (default /var/tmp/x0x-resilience)")
    p.add_argument("--allowlist", type=Path, default=None, help="Optional ERROR allowlist regex file")
    p.add_argument("--sample-interval-secs", type=float, default=30.0, help="Telemetry sample interval (default 30s)")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    scenario = args.scenario or args.scenario_pos
    if not scenario:
        parser.error("must specify a scenario via positional argument or --scenario {r0b,r2,r6}")
    args.scenario = scenario

    if args.dry_run:
        aq_ver, aq_src = detect_ant_quic_version(cargo_lock=args.cargo_lock, binary=args.binary)
        sched = build_schedule(
            scenario,
            duration_scale=args.duration_scale,
            warmup_secs=args.warmup_secs,
            cycles=args.cycles,
            nodes=args.nodes,
            ant_quic_version=aq_ver,
        )
        sched["ant_quic_source"] = aq_src
        print(json.dumps(sched, indent=2))
        return 0

    if sys.platform != "linux":
        print("ERROR: resilience-netns-soak.py requires Linux (use --dry-run on non-Linux hosts)", file=sys.stderr)
        return 2
    if args.binary is None or not args.binary.is_file():
        print(f"ERROR: --binary is required and must exist (got {args.binary})", file=sys.stderr)
        return 2

    runner = ResilienceSoakRunner(args)
    return runner.run()


if __name__ == "__main__":
    sys.exit(main())
