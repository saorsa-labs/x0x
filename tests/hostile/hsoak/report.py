"""Turn the run's observations into gates and a readable report.

A gate is ``pass`` / ``fail`` / ``warn`` with evidence. The run fails if any
hard gate fails. Thresholds are deliberately conservative defaults an operator
can override; the point of the soak is to surface a slope or a leak, not to
certify an exact number.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .common import fmt_duration


@dataclass
class Gate:
    name: str
    status: str  # pass | fail | warn | skip
    detail: str
    evidence: Any = None
    hard: bool = True


@dataclass
class Thresholds:
    dm_delivery_rate: float = 0.98
    kv_exact_rate: float = 1.0
    rss_anon_slope_mb_per_h: float = 10.0
    fd_growth_abs: int = 200
    thread_growth_abs: int = 64
    data_dir_slope_bytes_per_h: float = 50 * 1024 * 1024  # 50 MiB/h
    max_error_lines: int = 0
    # A slope is only a hard gate once its trailing window spans this long —
    # below it the number is warmup noise (the #1172 soak baseline grades the
    # anon-RSS slope only over h4–26 for exactly this reason).
    min_slope_window_s: float = 1800.0


def build_gates(*, workload: dict, resources: dict, faults: list, isolation: dict,
                thresholds: Thresholds) -> list[Gate]:
    gates: list[Gate] = []

    # ── Isolation (always hard) ─────────────────────────────────────────
    live_bad = isolation.get("live_peer_violations", [])
    gates.append(Gate(
        "isolation_no_public_peers",
        "fail" if live_bad else "pass",
        "a node reported a peer address outside the lab networks" if live_bad
        else "every reported peer address stayed inside the lab networks",
        evidence=live_bad or None,
    ))

    # ── Liveness: no unexpected exits / panics / watchdog aborts ─────────
    exits = {n: r.get("unexpected_exits", 0) for n, r in resources.items()
             if r.get("unexpected_exits")}
    gates.append(Gate(
        "no_unexpected_exits",
        "fail" if exits else "pass",
        f"{sum(exits.values())} unexpected daemon exit(s)" if exits
        else "no well-behaved daemon exited unexpectedly",
        evidence=exits or None,
    ))
    panics = {n: r["panic_lines"] for n, r in resources.items() if r.get("panic_lines")}
    gates.append(Gate(
        "no_panics",
        "fail" if panics else "pass",
        "panic / abort / OOM lines in a daemon log" if panics else "no panics",
        evidence=panics or None,
    ))
    sqlite = {n: r["sqlite_lines"] for n, r in resources.items() if r.get("sqlite_lines")}
    gates.append(Gate(
        "no_sqlite_corruption",
        "fail" if sqlite else "pass",
        "sqlite corruption / disk-full lines" if sqlite else "no sqlite corruption",
        evidence=sqlite or None,
    ))
    watchdog = {n: r["watchdog_lines"] for n, r in resources.items() if r.get("watchdog_lines")}
    gates.append(Gate(
        "no_watchdog_trips",
        "warn" if watchdog else "pass",
        "api-unserved watchdog / zero-peer-restart lines observed" if watchdog
        else "no watchdog trips",
        evidence=watchdog or None,
        hard=False,
    ))

    # ── Correctness: DMs among honest workers ────────────────────────────
    dm_rate = workload.get("dm", {}).get("delivery_rate")
    if dm_rate is None:
        gates.append(Gate("dm_delivery", "skip", "no honest DMs were attempted", hard=False))
    else:
        ok = dm_rate >= thresholds.dm_delivery_rate
        gates.append(Gate(
            "dm_delivery",
            "pass" if ok else "fail",
            f"durable DM delivery to history {dm_rate:.4f} "
            f"(threshold {thresholds.dm_delivery_rate})",
            evidence={k: workload["dm"].get(k) for k in
                      ("attempted", "http_ok", "delivered_in_history",
                       "send_errors", "undelivered_logical_ids")},
        ))

    # ── Correctness: group membership + message convergence ──────────────
    grp = workload.get("group", {})
    if not grp.get("created"):
        gates.append(Gate("group_convergence", "skip",
                          f"group not created: {grp.get('setup_error')}", hard=False))
    else:
        mem_ok = grp.get("membership", {}).get("converged")
        msg_ok = grp.get("message", {}).get("ok")
        status = "pass" if (mem_ok and msg_ok) else "fail"
        gates.append(Gate(
            "group_convergence", status,
            f"membership converged={mem_ok}, message converged={msg_ok}",
            evidence={"membership": grp.get("membership"), "message": grp.get("message")},
        ))

    # ── Correctness: KV convergence with exact bytes ─────────────────────
    kv = workload.get("kv", {})
    if not kv.get("created"):
        gates.append(Gate("kv_convergence", "skip",
                          f"store not created: {kv.get('error')}", hard=False))
    else:
        rate = kv.get("min_exact_rate")
        ok = rate is not None and rate >= thresholds.kv_exact_rate
        gates.append(Gate(
            "kv_convergence", "pass" if ok else "fail",
            f"min exact-value convergence across readers {rate} "
            f"(threshold {thresholds.kv_exact_rate})",
            evidence=kv.get("per_reader"),
        ))

    # ── Resource bounds (honest nodes only) ──────────────────────────────
    honest = {n: r for n, r in resources.items() if r.get("role") == "honest"}
    max_window = max((r.get("trailing_window_s", 0) or 0 for r in honest.values()), default=0)
    slope_hard = max_window >= thresholds.min_slope_window_s
    window_note = ("" if slope_hard else
                   f" [informational: trailing window {max_window/60:.0f} min < "
                   f"{thresholds.min_slope_window_s/60:.0f} min needed to grade a slope]")
    _resource_gate(gates, honest, "memory_bounded", "rss_anon_slope_mb_per_h",
                   thresholds.rss_anon_slope_mb_per_h, "MB/h anon-RSS slope (trailing window)",
                   hard=slope_hard, note=window_note)
    _resource_gate(gates, honest, "disk_bounded", "data_dir_slope_bytes_per_h",
                   thresholds.data_dir_slope_bytes_per_h, "bytes/h data-dir slope",
                   scale=1 / (1024 * 1024), unit="MiB/h", hard=slope_hard, note=window_note)
    # fd / thread absolute growth
    fd_bad = {}
    thr_bad = {}
    for n, r in honest.items():
        f0, f1 = r.get("fds_first"), r.get("fds_last")
        if isinstance(f0, int) and isinstance(f1, int) and f1 - f0 > thresholds.fd_growth_abs:
            fd_bad[n] = {"first": f0, "last": f1}
        t0, t1 = r.get("threads_first"), r.get("threads_last")
        if isinstance(t0, int) and isinstance(t1, int) and t1 - t0 > thresholds.thread_growth_abs:
            thr_bad[n] = {"first": t0, "last": t1}
    gates.append(Gate("fd_bounded", "fail" if fd_bad else "pass",
                      "file-descriptor growth over threshold" if fd_bad else "fd count bounded",
                      evidence=fd_bad or None))
    gates.append(Gate("threads_bounded", "fail" if thr_bad else "pass",
                      "thread growth over threshold" if thr_bad else "thread count bounded",
                      evidence=thr_bad or None))

    # ── ERROR log cleanliness (soft) ─────────────────────────────────────
    errs = {n: r["error_lines"] for n, r in resources.items()
            if len(r.get("error_lines", [])) > thresholds.max_error_lines}
    gates.append(Gate(
        "log_cleanliness",
        "warn" if errs else "pass",
        f"{sum(len(v) for v in errs.values())} unexpected ERROR line(s) across "
        f"{len(errs)} node(s)" if errs else "no unexpected ERROR lines",
        evidence={n: v[:10] for n, v in errs.items()} or None,
        hard=False,
    ))

    # ── Fault-specific gates ─────────────────────────────────────────────
    for eff in faults:
        gates.extend(_fault_gates(eff))

    return gates


def _resource_gate(gates, honest, name, field, threshold, label, scale=1.0, unit="MB/h",
                   hard=True, note=""):
    worst = None
    worst_node = None
    for n, r in honest.items():
        v = r.get(field)
        if isinstance(v, (int, float)) and (worst is None or v > worst):
            worst, worst_node = v, n
    if worst is None:
        gates.append(Gate(name, "skip", f"no {label} samples", hard=False))
        return
    over = worst > threshold
    status = ("pass" if not over else ("fail" if hard else "warn"))
    gates.append(Gate(
        name, status,
        f"worst {label} {worst * scale:.2f} {unit} on {worst_node} "
        f"(threshold {threshold * scale:.2f} {unit}){note}",
        evidence={n: r.get(field) for n, r in honest.items()},
        hard=hard,
    ))


def _fault_gates(eff: dict) -> list[Gate]:
    name = eff.get("name")
    obs = eff.get("observations", {})
    out: list[Gate] = []
    if name == "stranger_dm_flood":
        # No stranger flood DM may be delivered; the request queue must stay
        # under the documented 512 per-daemon cap.
        depths = obs.get("target_request_queue_depth", {})
        over = {k: v for k, v in depths.items() if isinstance(v, int) and v > 512}
        out.append(Gate(
            "fault.stranger_dm_flood.queue_bounded",
            "fail" if over else "pass",
            "a target's DM request queue exceeded the 512 cap" if over
            else f"request queues bounded; rogue saw statuses {obs.get('http_statuses')}",
            evidence={"queue_depth": depths, "reasons": obs.get("reasons")},
        ))
    elif name == "file_offer_flood":
        before = obs.get("target_transfer_count_before")
        after = obs.get("target_transfer_count_after")
        # Flagged for review, not a hard fail by itself: an unbounded pending
        # offer table is the #2476 concern. Grade as warn with the numbers so
        # the finding is attributable.
        grew = (isinstance(before, int) and isinstance(after, int)
                and after - before > 200)
        out.append(Gate(
            "fault.file_offer_flood.offers_bounded",
            "warn" if grew else "pass",
            f"pending transfers {before} -> {after} under {eff.get('attempts')} offers"
            + (" (unbounded pending-offer table — see #2476)" if grew else ""),
            evidence=obs,
            hard=False,
        ))
    elif name == "removed_member_chatter":
        checks = obs.get("leaked_to")
        if checks is None:
            # The scenario stopped before its check (no rogue, no group, or
            # the rogue could not join): nothing was graded.
            out.append(Gate(
                "fault.removed_member.no_leak", "skip",
                "post-removal check did not run: " + "; ".join(eff.get("notes") or ["no observations"]),
                evidence=obs, hard=False,
            ))
        else:
            leaked = sorted(k for k, v in checks.items() if v is True)
            unchecked = sorted(k for k, v in checks.items() if v is None)
            if leaked:
                status = "fail"
                detail = f"a removed member's post-removal message reached {', '.join(leaked)}"
            elif unchecked or not checks:
                # Could not check every honest member: inconclusive, which
                # fails the gate rather than passing it as "no leak".
                status = "fail"
                detail = ("inconclusive: could not check "
                          + (", ".join(unchecked) if unchecked else "any honest member")
                          + " for the post-removal message")
            else:
                status = "pass"
                detail = f"no post-removal message leaked to {len(checks)} honest member(s)"
            out.append(Gate("fault.removed_member.no_leak", status, detail, evidence=obs))
    elif name == "reconnect_churn":
        rc = obs.get("reconnected")
        out.append(Gate(
            "fault.reconnect_churn.rejoined",
            "pass" if rc else "fail",
            f"restarted worker reconnected={rc}, peers_after={obs.get('peers_after')}",
            evidence=obs,
        ))
    return out


def verdict(gates: list[Gate]) -> str:
    if any(g.status == "fail" and g.hard for g in gates):
        return "FAIL"
    if any(g.status == "warn" for g in gates):
        return "PASS-WITH-WARNINGS"
    return "PASS"


def render_markdown(*, meta: dict, gates: list[Gate], workload: dict, resources: dict,
                    faults: list, topology: dict, wire: list = None) -> str:
    v = verdict(gates)
    lines = [
        f"# x0x hostile-peer soak — {v}",
        "",
        f"- harness: `{meta.get('harness')}` run `{meta.get('run_id')}`",
        f"- x0xd: `{meta.get('x0xd_version')}` sha256 `{meta.get('x0xd_sha256','')[:16]}` "
        f"(main @ `{meta.get('git_head','')[:12]}`{', dirty' if meta.get('git_dirty') else ''})",
        f"- duration: {fmt_duration(meta.get('duration_s', 0))}  "
        f"(started {meta.get('started')}, ended {meta.get('ended')})",
        f"- isolation: {meta.get('isolation_mode')}  |  lab networks: "
        f"{', '.join(topology.get('lab_networks', []))}",
        f"- nodes: {len(topology.get('nodes', []))} "
        f"({meta.get('n_hubs')} hub / {meta.get('n_workers')} worker / {meta.get('n_rogues')} rogue"
        + (f" / {meta.get('n_wire_hostile')} wire-hostile" if meta.get('n_wire_hostile') else "")
        + ")",
        "",
        "## Gates",
        "",
        "| Gate | Result | Detail |",
        "|---|---|---|",
    ]
    icon = {"pass": "✅ pass", "fail": "❌ FAIL", "warn": "⚠️ warn", "skip": "— skip"}
    for g in gates:
        tag = icon.get(g.status, g.status)
        if g.status == "fail" and not g.hard:
            tag = "❌ fail (soft)"
        lines.append(f"| `{g.name}` | {tag} | {g.detail} |")
    lines += ["", "## Workload", ""]
    dm = workload.get("dm", {})
    if dm:
        lat = dm.get("sse_latency_ms", {})
        lines.append(f"- DMs: {dm.get('http_ok')}/{dm.get('attempted')} accepted, "
                     f"{dm.get('delivered_in_history')} in history "
                     f"(rate {dm.get('delivery_rate')}); "
                     f"live latency p50={lat.get('p50')}ms p95={lat.get('p95')}ms")
    grp = workload.get("group", {})
    if grp.get("created"):
        lines.append(f"- Group: membership {grp.get('membership', {}).get('active')}, "
                     f"message {grp.get('message', {}).get('seen')}")
    kv = workload.get("kv", {})
    if kv.get("created"):
        lines.append(f"- KV: {kv.get('keys_written')} keys, min exact rate "
                     f"{kv.get('min_exact_rate')}")
    lines += ["", "## Resources (honest nodes)", "",
              "| Node | role | RSS first→last (MB) | anonRSS slope (MB/h) | "
              "fds →| threads →| data-dir →(MiB) | exits |",
              "|---|---|---|---|---|---|---|---|"]
    for n, r in resources.items():
        if r.get("role") != "honest":
            continue
        dd0 = (r.get('data_dir_bytes_first') or 0) / (1024 * 1024)
        dd1 = (r.get('data_dir_bytes_last') or 0) / (1024 * 1024)
        lines.append(
            f"| {n} | {r.get('role')} | {r.get('rss_mb_first')}→{r.get('rss_mb_last')} | "
            f"{_fmt(r.get('rss_anon_slope_mb_per_h'))} | "
            f"{r.get('fds_first')}→{r.get('fds_last')} | "
            f"{r.get('threads_first')}→{r.get('threads_last')} | "
            f"{dd0:.1f}→{dd1:.1f} | {r.get('unexpected_exits')} |")
    lines += ["", "## Fault scenarios", ""]
    for eff in faults:
        dur = ((eff.get("ended_ms") or 0) - eff.get("started_ms", 0)) / 1000.0
        lines.append(f"### `{eff.get('name')}` ({dur:.0f}s, {eff.get('attempts')} actions)")
        lines.append("")
        lines.append(f"```json\n{_short_json(eff.get('observations', {}))}\n```")
        for note in eff.get("notes", [])[:5]:
            lines.append(f"- note: {note}")
        lines.append("")
    if wire:
        lines += ["## Wire-level hostile peers", ""]
        for s in wire:
            lines.append(f"### `{s.get('label')}` → {s.get('hub')}")
            lines.append(f"```json\n{_short_json(s.get('totals', {}))}\n```")
            for e in s.get("errors", [])[:3]:
                lines.append(f"- error: {e}")
            lines.append("")
    return "\n".join(lines) + "\n"


def _fmt(v):
    return f"{v:.2f}" if isinstance(v, (int, float)) else "—"


def _short_json(obj) -> str:
    import json
    s = json.dumps(obj, indent=2, default=str)
    return s if len(s) < 2000 else s[:2000] + "\n…(truncated)"
