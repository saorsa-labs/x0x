"""Resource and health sampling for the well-behaved nodes.

Per sample, per honest node: RSS / anonymous RSS / fd / thread counts from
its own machine, daemon-reported bandwidth and gossip counters, data-dir disk
use, whether the daemon exited unexpectedly, and whether its log grew any
ERROR / panic / sqlite-corruption lines (a small allowlist covers the teardown
noise intentional churn produces).

Memory, CPU, disk and bandwidth bounds are graded in ``report.py`` from the
trailing-window slope of these samples, the way the resilience soak grades its
anon-RSS slope — a soak cannot prove zero growth, only a bounded rate.
"""

from __future__ import annotations

import re
import threading
import time
from dataclasses import dataclass, field
from typing import Any

from .common import dig, log, ols_slope

PANIC_RE = re.compile(r"(panicked at|RUST_BACKTRACE|stack backtrace:|fatal runtime error|"
                      r"SIGSEGV|SIGABRT|memory allocation of)", re.IGNORECASE)
SQLITE_RE = re.compile(r"(SQLITE_CORRUPT|database disk image is malformed|database or disk is full|"
                       r"SQLITE_FULL|SQLITE_IOERR)", re.IGNORECASE)
# Log scanning reads forward from a tracked offset in chunks of this size,
# at most this many chunks per sample.
LOG_SCAN_CHUNK = 1_000_000
LOG_SCAN_MAX_CHUNKS = 16
ERROR_RE = re.compile(r'(\bERROR\b|"level"\s*:\s*"ERROR")')
# Only a real trip, never the startup INFO "armed" line (which itself
# contains the words "watchdog", "unserved", "miss_threshold" and
# "abort_on_stall"). Require a genuine trip phrase that the armed line and the
# per-miss WARN do not contain.
WATCHDOG_RE = re.compile(
    r"(std::process::abort|process::abort\(\)|watchdog.*(tripp|fired)|"
    r"unserved for \d|zero[- ]?peer.*(restart|exit)|self-?heal)", re.IGNORECASE)

# ERROR lines that intentional churn (SIGTERM/SIGKILL, blocked direct paths)
# legitimately produces. Kept narrow so a genuine runtime error still counts.
DEFAULT_ERROR_ALLOW = [
    re.compile(r"ant_quic.*(shutdown|closed|closing|cancelled|canceled|stopped|endpoint)", re.I),
    re.compile(r"(graceful shutdown|shutting down|shutdown signal).*(closed|broken pipe|reset)", re.I),
    re.compile(r"(quinn_proto|ant_quic::(connection|endpoint)).*(LocallyClosed|ApplicationClosed|ConnectionLost)", re.I),
    re.compile(r"NAT traversal failed for peer", re.I),
    re.compile(r"spill forwarder closed", re.I),
    re.compile(r"direct internal_tx full", re.I),
    # A per-request DM outcome, not a daemon fault: the recipient had no
    # current v2 durable-ACK capability advert (races the 5-min caps
    # republish early in a run, or the recipient has durable history off).
    re.compile(r"recipient_ack_semantics_unavailable", re.I),
    re.compile(r"recipient does not advertise durable application ACK", re.I),
]


@dataclass
class NodeSeries:
    name: str
    role: str
    samples: list[dict] = field(default_factory=list)
    log_offset: int = 0
    log_resets: int = 0
    error_lines: list[str] = field(default_factory=list)
    panic_lines: list[str] = field(default_factory=list)
    sqlite_lines: list[str] = field(default_factory=list)
    watchdog_lines: list[str] = field(default_factory=list)
    unexpected_exits: int = 0


class Monitor(threading.Thread):
    def __init__(self, cluster, interval_s: float = 15.0, allow: list = None) -> None:
        super().__init__(daemon=True, name="monitor")
        self.cluster = cluster
        self.interval_s = interval_s
        self.allow = DEFAULT_ERROR_ALLOW + (allow or [])
        self.stop_flag = threading.Event()
        self.series: dict[str, NodeSeries] = {
            n.name: NodeSeries(n.name, n.role) for n in cluster.all_daemons
        }
        self.started_at = time.time()

    def stop(self) -> None:
        self.stop_flag.set()

    def run(self) -> None:
        # Group daemons by host so each host is sampled in one call.
        while not self.stop_flag.is_set():
            try:
                self.sample_once()
            except Exception as exc:
                log(f"monitor sample error: {exc!r}")
            self.stop_flag.wait(self.interval_s)
        try:
            self.sample_once()
        except Exception:
            pass

    def sample_once(self) -> None:
        t = time.time() - self.started_at
        by_host: dict[int, list] = {}
        for n in self.cluster.all_daemons:
            by_host.setdefault(id(n.host), []).append(n)
        for nodes in by_host.values():
            host = nodes[0].host
            live = [n for n in nodes if n.proc is not None]
            pids = [n.proc.pid for n in live if n.proc]
            proc_stats = host.sample(pids) if pids else {"pids": {}}
            du = host.du([n.data_dir for n in live])
            for n in live:
                self._sample_node(n, t, proc_stats, du)

    def _sample_node(self, node, t: float, proc_stats: dict, du: dict) -> None:
        s = self.series[node.name]
        pid = node.proc.pid if node.proc else None
        pstat = dig(proc_stats, "pids", str(pid), default={}) if pid else {}
        # Unexpected exit detection
        if node.note_if_exited():
            s.unexpected_exits += 1
            log(f"UNEXPECTED EXIT: {node.name} exit={node.proc.exit_code if node.proc else '?'}")
        # Daemon self-report (cheap GETs)
        health = node.try_get("/health", timeout=8)
        status = node.try_get("/status", timeout=8)
        gossip = node.try_get("/diagnostics/gossip", timeout=12)
        netstat = node.try_get("/network/status", timeout=8)
        sample = {
            "t": round(t, 1),
            "alive": bool(pstat.get("alive")),
            "rss_mb": pstat.get("VmRSS"),
            "rss_anon_mb": pstat.get("RssAnon"),
            "cpu_s": pstat.get("cpu_s"),
            "threads": pstat.get("threads"),
            "fds": pstat.get("fds"),
            "data_dir_bytes": du.get(node.data_dir),
            "health_ok": dig(health, "ok"),
            "peers": dig(health, "peers"),
            "status": dig(status, "status"),
            "uptime_secs": dig(health, "uptime_secs") or dig(status, "uptime_secs"),
            "bandwidth": self._bandwidth(netstat, gossip),
            "gossip": self._gossip_counters(gossip),
            "events_connected": node.events_connected(),
        }
        s.samples.append(sample)
        self._scan_log(node, s)

    def _bandwidth(self, netstat, gossip) -> dict:
        out = {}
        for key in ("bytes_sent", "bytes_received", "upload_mbps", "relay_bytes"):
            v = dig(netstat, key)
            if v is not None:
                out[key] = v
        part = dig(gossip, "participation", default={})
        if isinstance(part, dict):
            for key in ("relay_bytes", "epidemic_forward_bytes", "own_publish_bytes",
                        "unsubscribed_refused_frames"):
                if key in part:
                    out[f"participation.{key}"] = part[key]
        return out

    def _gossip_counters(self, gossip) -> dict:
        out = {}
        adm = dig(gossip, "pubsub_stages", "admission", default={})
        if isinstance(adm, dict):
            for key in ("dropped_critical_hard_error", "cooling", "shed"):
                if key in adm:
                    out[f"admission.{key}"] = adm[key]
        disp = dig(gossip, "dispatcher", default={})
        if isinstance(disp, dict):
            for lane in ("pubsub", "membership", "bulk"):
                od = dig(disp, lane, "over_1s_count")
                if od is not None:
                    out[f"dispatcher.{lane}.over_1s"] = od
        for key in ("inner_envelope_verify",):
            v = dig(gossip, key, "count")
            if v is not None:
                out[f"{key}.count"] = v
        return out

    def _scan_log(self, node, s: NodeSeries) -> None:
        # Read forward from the byte offset the last scan stopped at, so no
        # line is missed between samples however fast the log grows. A file
        # smaller than the offset was rotated or truncated (a restart can
        # recreate it): start again from the beginning.
        for _ in range(LOG_SCAN_MAX_CHUNKS):
            got = node.host.read_from(node.log_path, s.log_offset, LOG_SCAN_CHUNK)
            if got is None:
                return
            size, data = got
            if size < s.log_offset:
                s.log_offset = 0
                s.log_resets += 1
                continue
            if not data:
                return
            end = data.rfind(b"\n")
            if end < 0:
                if len(data) < LOG_SCAN_CHUNK:
                    return  # an unfinished last line; read it whole next time
                end = len(data) - 1  # a line longer than a chunk: scan it in parts
            s.log_offset += end + 1
            self._scan_lines(data[: end + 1].decode("utf-8", errors="replace"), s)
            if len(data) < LOG_SCAN_CHUNK:
                return
        # Still behind after the per-sample cap. The offset is kept, so the
        # next sample carries on from here and nothing is skipped.

    def _scan_lines(self, text: str, s: NodeSeries) -> None:
        for line in text.splitlines():
            if PANIC_RE.search(line) and line not in s.panic_lines[-5:]:
                s.panic_lines.append(line.strip()[:500])
            if SQLITE_RE.search(line) and line not in s.sqlite_lines[-5:]:
                s.sqlite_lines.append(line.strip()[:500])
            if WATCHDOG_RE.search(line) and line not in s.watchdog_lines[-5:]:
                s.watchdog_lines.append(line.strip()[:500])
            if ERROR_RE.search(line) and not any(a.search(line) for a in self.allow):
                key = line.strip()[:300]
                if key not in s.error_lines[-8:]:
                    s.error_lines.append(key)

    # ── derived ───────────────────────────────────────────────────────────

    def resource_report(self, trailing_frac: float = 0.5) -> dict:
        out = {}
        for name, s in self.series.items():
            pts = [(x["t"], x) for x in s.samples if x.get("alive")]
            if len(pts) < 3:
                out[name] = {"role": s.role, "samples": len(pts), "note": "too few samples"}
                continue
            tail = pts[int(len(pts) * (1 - trailing_frac)):]
            tail_span_s = (tail[-1][0] - tail[0][0]) if len(tail) >= 2 else 0.0
            def slope(field: str):
                series = [(t, x[field]) for t, x in tail if isinstance(x.get(field), (int, float))]
                per_s = ols_slope(series)
                return per_s * 3600 if per_s is not None else None
            first = pts[0][1]
            last = pts[-1][1]
            out[name] = {
                "role": s.role,
                "samples": len(pts),
                "trailing_window_s": round(tail_span_s, 1),
                "rss_mb_first": first.get("rss_mb"),
                "rss_mb_last": last.get("rss_mb"),
                "rss_anon_slope_mb_per_h": slope("rss_anon_mb"),
                "rss_slope_mb_per_h": slope("rss_mb"),
                "fds_first": first.get("fds"),
                "fds_last": last.get("fds"),
                "threads_first": first.get("threads"),
                "threads_last": last.get("threads"),
                "data_dir_bytes_first": first.get("data_dir_bytes"),
                "data_dir_bytes_last": last.get("data_dir_bytes"),
                "data_dir_slope_bytes_per_h": slope("data_dir_bytes"),
                "peers_last": last.get("peers"),
                "unexpected_exits": s.unexpected_exits,
                "error_lines": s.error_lines[:20],
                "panic_lines": s.panic_lines[:20],
                "sqlite_lines": s.sqlite_lines[:20],
                "watchdog_lines": s.watchdog_lines[:20],
            }
        return out
