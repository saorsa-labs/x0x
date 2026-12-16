"""x0x hostile-peer soak — orchestrator entry point.

    python3 -m hsoak --x0xd <path> --duration 10m --out <dir> [--isolation netns|config]
                     [--hubs N --workers N --rogues N] [--profile smoke|dev|soak]
                     [--lab-cidr 10.9.0.0/24 ...] [--ssh-host name=user@host:lab_ip ...]

Starts a private, isolated x0x test network, runs a DM / group / KV workload
while fault scenarios misbehave against it, and writes a pass/fail report.
"""

from __future__ import annotations

import argparse
import json
import random
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

from . import HARNESS_VERSION
from .common import (die, fmt_duration, log, parse_duration, set_log_file, sha256_file,
                     utc_now_iso, write_json)
from .cluster import Cluster
from .hosts import LocalHost, SshHost
from .isolation import IsolationError, LabPolicy, enter_netns, netns_state, REEXEC_MARKER
from .report import Thresholds, build_gates, render_markdown, verdict
from . import faults as faultmod
from .workload import DmWorkload, GroupWorkload, KvWorkload

PROFILES = {
    # name: (hubs, workers, rogues, dm_pairs_per_tick, tick_s)
    "smoke": (1, 3, 1, 2, 2.0),
    "dev": (1, 5, 2, 3, 2.0),
    "soak": (2, 8, 3, 4, 2.0),
}


def parse_args(argv):
    p = argparse.ArgumentParser(prog="hsoak", description="x0x hostile-peer soak harness")
    p.add_argument("--x0xd", required=True, help="path to the release x0xd under test")
    p.add_argument("--out", required=True, help="output directory for this run")
    p.add_argument("--duration", default="10m", help="total run time, e.g. 10m, 2h, 24h")
    p.add_argument("--profile", choices=sorted(PROFILES), default="dev")
    p.add_argument("--hubs", type=int, default=None)
    p.add_argument("--workers", type=int, default=None)
    p.add_argument("--rogues", type=int, default=None)
    p.add_argument("--isolation", choices=("netns", "config"), default="netns",
                   help="netns: re-exec in a loopback-only namespace (Linux single box); "
                        "config: rely on config-level isolation (multi-host / no namespaces)")
    p.add_argument("--lab-cidr", action="append", default=[],
                   help="extra private CIDR(s) the lab may use (multi-host)")
    p.add_argument("--ssh-host", action="append", default=[],
                   help="extra lab machine name=ssh_target=lab_ip (repeatable)")
    p.add_argument("--log-level", default="info")
    p.add_argument("--monitor-interval", type=float, default=15.0)
    p.add_argument("--seed", type=int, default=0xC0FFEE)
    p.add_argument("--git-repo", default=None, help="repo path for provenance (default: x0xd's)")
    p.add_argument("--network-id", default=None, help="override the private plane id")
    p.add_argument("--hostile-peer", default=None,
                   help="path to the x0x-hostile-peer binary (wire-level faults)")
    p.add_argument("--wire-hostile", type=int, default=0,
                   help="number of wire-level hostile peers to run")
    return p.parse_args(argv)


def provenance(args) -> dict:
    x0xd = Path(args.x0xd).resolve()
    prov = {
        "harness_version": HARNESS_VERSION,
        "x0xd_path": str(x0xd),
        "x0xd_sha256": sha256_file(x0xd),
        "x0xd_mtime": x0xd.stat().st_mtime,
    }
    try:
        prov["x0xd_version"] = subprocess.run([str(x0xd), "--version"], capture_output=True,
                                              text=True, timeout=30).stdout.strip()
    except Exception as exc:
        prov["x0xd_version"] = f"error: {exc}"
    repo = Path(args.git_repo) if args.git_repo else x0xd.parents[2] if len(x0xd.parents) > 2 else None
    if repo and (repo / ".git").exists():
        def git(*a):
            try:
                return subprocess.run(["git", "-C", str(repo), *a], capture_output=True,
                                      text=True, timeout=30).stdout.strip()
            except Exception:
                return ""
        prov["git_head"] = git("rev-parse", "HEAD")
        prov["git_branch"] = git("rev-parse", "--abbrev-ref", "HEAD")
        prov["git_dirty"] = bool(git("status", "--porcelain"))
    return prov


def build_hosts(args) -> list:
    hosts = [LocalHost("local", "127.0.0.1")]
    for spec in args.ssh_host:
        parts = spec.split("=")
        if len(parts) != 3:
            die(f"--ssh-host must be name=ssh_target=lab_ip, got {spec!r}")
        name, target, lab_ip = parts
        hosts.append(SshHost(name, target, lab_ip))
    return hosts


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    args = parse_args(argv)

    # ── isolation: re-exec into a loopback-only netns before anything else ──
    if args.isolation == "netns" and len(args.ssh_host) == 0:
        if not REEXEC_MARKER in __import__("os").environ:
            try:
                enter_netns(["-m", "hsoak", *argv])  # replaces this process on success
            except IsolationError as exc:
                die(f"netns isolation unavailable: {exc}. "
                    f"Re-run with --isolation config on a single trusted box, "
                    f"or ensure unshare(1) and user namespaces are available.")
        else:
            try:
                enter_netns([])  # validates we are inside loopback-only
            except IsolationError as exc:
                die(f"netns validation failed: {exc}")

    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    set_log_file(out / "harness.log")
    rng = random.Random(args.seed)

    hubs, workers, rogues, pairs_per_tick, tick_s = PROFILES[args.profile]
    if args.hubs is not None:
        hubs = args.hubs
    if args.workers is not None:
        workers = args.workers
    if args.rogues is not None:
        rogues = args.rogues

    duration_s = parse_duration(args.duration)
    run_id = f"{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-{rng.randint(0x1000,0xffff):04x}"
    network_id = args.network_id or f"x0x.hsoak.{run_id}"
    prov = provenance(args)

    log(f"hostile soak {run_id}: profile={args.profile} duration={fmt_duration(duration_s)} "
        f"isolation={args.isolation} x0xd={prov.get('x0xd_version')} "
        f"head={prov.get('git_head','')[:12]}")

    policy = LabPolicy(args.lab_cidr)
    hosts = build_hosts(args)
    nstate = netns_state()
    log(f"network namespace state: interfaces={nstate.get('interfaces')} "
        f"offbox_route={nstate.get('offbox_route')}")

    cluster = Cluster(run_dir=str(out), x0xd=str(Path(args.x0xd).resolve()),
                      network_id=network_id, policy=policy, hosts=hosts,
                      log_level=args.log_level, n_hubs=hubs, n_workers=workers,
                      n_rogues=rogues, rng=rng)

    meta = {
        "harness": f"hsoak/{HARNESS_VERSION}", "run_id": run_id,
        "x0xd_version": prov.get("x0xd_version"), "x0xd_sha256": prov.get("x0xd_sha256"),
        "git_head": prov.get("git_head"), "git_dirty": prov.get("git_dirty"),
        "isolation_mode": args.isolation, "profile": args.profile,
        "n_hubs": hubs, "n_workers": workers, "n_rogues": rogues,
        "n_wire_hostile": args.wire_hostile,
        "started": utc_now_iso(),
    }

    # Lazy import so a run without wire-hostile peers needs no Rust binary.
    monitor = None
    wire_peers = []
    stop = threading.Event()
    interrupted = {"n": 0}

    def on_signal(signum, _frame):
        interrupted["n"] += 1
        log(f"signal {signum}; stopping")
        stop.set()
    signal.signal(signal.SIGINT, on_signal)
    signal.signal(signal.SIGTERM, on_signal)

    fault_effects = []
    isolation_findings = {"live_peer_violations": []}
    workload_summary = {}
    t0 = time.time()
    try:
        cluster.start_all(stagger_s=2.0)
        write_json(out / "topology.json", cluster.topology())

        from .monitor import Monitor
        monitor = Monitor(cluster, interval_s=args.monitor_interval)
        monitor.start()

        # Workload wiring.
        dm = DmWorkload(cluster.workers)
        dm.trust_mesh()
        for w in cluster.workers:
            w.start_events(dm.note_sse)
        group = GroupWorkload(cluster.hubs[0], cluster.workers)
        gsetup = group.setup()
        kv = KvWorkload(cluster.hubs[0], cluster.workers)
        ksetup = kv.setup()
        log(f"workload set up: group={gsetup.get('created')} kv={ksetup.get('created')}")

        # Wire-level hostile peers (optional).
        if args.wire_hostile > 0 and args.hostile_peer:
            from .hostile import start_wire_hostile_peers
            wire_peers = start_wire_hostile_peers(args.hostile_peer, cluster, args.wire_hostile,
                                                  out, stop)
            cluster.wire_hostile = wire_peers

        # Fault schedule: cycle through scenarios across the run, with the
        # workload ticking continuously in a background thread.
        scenarios = [
            faultmod.StrangerDmFlood(),
            faultmod.PublishFlood(),
            faultmod.FileOfferFlood(),
            faultmod.ReconnectChurn(),
            faultmod.RemovedMemberChatter(group),
        ]
        scenarios = [s for s in scenarios if s.applicable(cluster)]

        wl_stop = threading.Event()
        def workload_loop():
            while not wl_stop.is_set() and not stop.is_set():
                try:
                    dm.tick(pairs_per_tick, rng)
                    kv.tick()
                except Exception as exc:
                    log(f"workload tick error: {exc!r}")
                wl_stop.wait(tick_s)
        wl_thread = threading.Thread(target=workload_loop, daemon=True, name="workload")
        wl_thread.start()

        # Let the mesh settle and group/KV converge before faults begin.
        settle = min(45.0, max(15.0, duration_s * 0.08))
        log(f"settling {settle:.0f}s before fault injection")
        _sleep_until(t0 + settle, stop)

        group_membership = group.converge_membership(timeout_s=min(120.0, duration_s * 0.3))
        log(f"group membership converge: {group_membership.get('converged')}")

        # Divide the remaining time among fault scenarios, cycling.
        audit_last = 0.0
        cycle = 0
        while not stop.is_set() and (time.time() - t0) < duration_s:
            scen = scenarios[cycle % len(scenarios)] if scenarios else None
            cycle += 1
            remaining = duration_s - (time.time() - t0)
            if remaining <= 5:
                break
            budget = max(10.0, min(remaining / 2, duration_s / max(4, len(scenarios) * 2)))
            if scen is not None:
                log(f"fault: {scen.name} (budget {budget:.0f}s)")
                try:
                    eff = scen.run(cluster, rng, budget, stop)
                    fault_effects.append(_effect_dict(eff))
                except Exception as exc:
                    log(f"fault {scen.name} error: {exc!r}")
            # Live isolation audit each cycle.
            bad = cluster.audit_live_peers()
            if bad:
                isolation_findings["live_peer_violations"].extend(bad)
                log(f"ISOLATION VIOLATION: {bad}")
            _sleep_until(time.time() + 3, stop)

        wl_stop.set()
        wl_thread.join(timeout=10)

        # ── reconcile correctness after the faults ──────────────────────
        nodes_by_name = {n.name: n for n in cluster.all_daemons}
        if group.converge_membership:
            group_message = group.converge_message(timeout_s=min(90.0, duration_s * 0.3))
        workload_summary = {
            "dm": dm.reconcile(nodes_by_name, settle_s=min(25.0, max(10.0, duration_s * 0.05))),
            "group": {"created": group.created, "setup_error": gsetup.get("error"),
                      "group_id": group.group_id,
                      "membership": group_membership,
                      "message": group.message_convergence},
            "kv": kv.reconcile(settle_s=min(25.0, max(10.0, duration_s * 0.05))),
        }
        for w in cluster.workers:
            w.stop_events()

    except IsolationError as exc:
        die(f"isolation error during run: {exc}")
    except Exception as exc:
        log(f"RUN ERROR: {exc!r}")
        import traceback
        (out / "run-error.txt").write_text(traceback.format_exc())
    finally:
        if monitor is not None:
            monitor.stop()
            monitor.join(timeout=20)
        stop.set()
        for wp in wire_peers:
            try:
                wp.stop_now()
                wp.join(timeout=10)
            except Exception:
                pass
        # Final isolation audit before teardown.
        try:
            bad = cluster.audit_live_peers()
            if bad:
                isolation_findings["live_peer_violations"].extend(bad)
        except Exception:
            pass
        cluster.stop_all(grace=10.0)

    meta["ended"] = utc_now_iso()
    meta["duration_s"] = time.time() - t0

    resources = monitor.resource_report() if monitor else {}
    wire_summaries = []
    for wp in wire_peers:
        try:
            wire_summaries.append(wp.summary())
        except Exception:
            pass
    thresholds = Thresholds()
    gates = build_gates(workload=workload_summary, resources=resources,
                        faults=fault_effects, isolation=isolation_findings,
                        thresholds=thresholds)
    if wire_summaries:
        gates.append(_wire_gate(wire_summaries, resources))
    v = verdict(gates)

    report = {
        "meta": meta, "provenance": prov, "verdict": v,
        "thresholds": thresholds.__dict__,
        "gates": [g.__dict__ for g in gates],
        "workload": workload_summary,
        "resources": resources,
        "faults": fault_effects,
        "wire_hostile": wire_summaries,
        "isolation": isolation_findings,
        "netns_state": nstate,
        "topology": cluster.topology(),
    }
    write_json(out / "report.json", report)
    md = render_markdown(meta=meta, gates=gates, workload=workload_summary,
                         resources=resources, faults=fault_effects, topology=cluster.topology(),
                         wire=wire_summaries)
    (out / "summary.md").write_text(md, encoding="utf-8")
    print("\n" + md)
    log(f"VERDICT: {v}  (report: {out/'report.json'})")
    return 0 if v != "FAIL" else 1


def _wire_gate(wire_summaries, resources):
    from .report import Gate
    # The backbone hubs absorb the wire faults; grade their survival here
    # (the detailed slope/exit/panic gates already cover every honest node).
    total_actions = sum(sum(v for d in s.get("totals", {}).values() for v in d.values())
                        for s in wire_summaries)
    hub_exits = sum(r.get("unexpected_exits", 0) for n, r in resources.items()
                    if n.startswith("hub"))
    hub_panics = sum(len(r.get("panic_lines", [])) for n, r in resources.items()
                     if n.startswith("hub"))
    bad = hub_exits or hub_panics
    return Gate(
        "wire_faults_tolerated",
        "fail" if bad else "pass",
        (f"backbone hub exited/panicked under wire faults (exits={hub_exits}, panics={hub_panics})"
         if bad else
         f"{len(wire_summaries)} wire peer(s) drove ~{int(total_actions)} hostile actions; "
         f"backbone hubs stayed up with no panic"),
        evidence={"peers": wire_summaries},
    )


def _effect_dict(eff) -> dict:
    return {"name": eff.name, "started_ms": eff.started_ms, "ended_ms": eff.ended_ms,
            "attempts": eff.attempts, "observations": eff.observations, "notes": eff.notes}


def _sleep_until(deadline: float, stop: threading.Event) -> None:
    while time.time() < deadline and not stop.is_set():
        stop.wait(min(1.0, max(0.0, deadline - time.time())))


if __name__ == "__main__":
    sys.exit(main())
