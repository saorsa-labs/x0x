#!/usr/bin/env python3
"""Summarise a soak results dir into SUMMARY.md, including the bounded-RSS assertion.

The assertion is reported only. With --enforce-rss a verdict other than PASS exits with status 3.
"""
import argparse, json, os, sys, csv, re
from collections import defaultdict
from statistics import median
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import ARM_ALLOCATOR, FAIL, RSS_LIMITS, SKIP, SOFT, evaluate_bounded_rss, outcome_of

ap = argparse.ArgumentParser(description=__doc__)
ap.add_argument("results"); ap.add_argument("inventory"); ap.add_argument("out"); ap.add_argument("meta", nargs="?")
ap.add_argument("--enforce-rss", action="store_true")
args = ap.parse_args()
res, inv_path, out = args.results, args.inventory, args.out
def load(path):
    return json.load(open(path)) if path and os.path.exists(path) else {}
def load_lines(name):
    path = os.path.join(res, name)
    return [json.loads(l) for l in open(path)] if os.path.exists(path) else []
meta = load(args.meta)
preflight = load(os.path.join(res, "preflight.json"))
arm = preflight.get("arm")

inv = [tuple(l.rstrip("\n").split("\t")[:2]) for l in open(inv_path) if l.strip()]
invset = set(inv)
matrix = json.load(open(os.path.join(res, "matrix.json")))
rows = matrix["rows"]

events = []
ep = os.path.join(res, "events.jsonl")
if os.path.exists(ep):
    for l in open(ep):
        try: events.append(json.loads(l))
        except Exception: pass

def route_of(key):
    k = re.sub(r"^(NEG|E2E|CONFIG)\s+", "", key)
    parts = k.split(" ", 1)
    if len(parts) < 2: return None
    meth, path = parts
    path = path.split(" ")[0].split("?")[0]
    return (meth, path)

by_route = defaultdict(list)
for r in rows:
    by_route[r["route"]].append(r)

covered = {}
for key in by_route:
    rt = route_of(key)
    if rt in invset and any(r["pass"] + r["fail"] + r.get("soft", 0) for r in by_route[key]):
        covered.setdefault(rt, []).append(key)

events_by_outcome = defaultdict(lambda: defaultdict(list))
for e in events:
    events_by_outcome[outcome_of(e)][e["route"]].append(e)
fails_by_key = events_by_outcome[FAIL]

PORTS = {"a": 18701, "b": 18702, "d": 18704}
NAMES = {"a": "soak-a-studio1", "b": "soak-b-studio1", "d": "soak-d-studio1"}

def repro(key, e):
    rt = route_of(key)
    node = e.get("node")
    if key.startswith("CLI "):
        return "on the VM: X0X_HOME=~/soak-xx311/soak-a-studio1/data ~/soak/src/target/soak-%s/release/x0x --api http://127.0.0.1:18701 %s" % (arm or "jemalloc", key[len("CLI x0x "):])
    if rt:
        meth, path = rt
        return "on the VM: curl -s -X %s -H \"Authorization: Bearer $(cat ~/soak-xx311/%s/data/api-token)\" -H 'Content-Type: application/json' http://127.0.0.1:%d%s  (fill path params as in the detail; case: %s)" % (meth, NAMES.get(node, "soak-a-studio1"), PORTS.get(node, 18701), path, e.get("test"))
    return "see events.jsonl for key %s" % key

def clean(s, n=500):
    return str(s)[:n].replace(chr(96), "'").replace("\n", " ").replace("|", "\\|")

L = []
done = os.path.exists(os.path.join(res, "DONE"))
L.append("# x0x full-API soak\n")
L.append("State: %s (matrix updated %s UTC, cycles completed: %s)\n" % ("finished" if done else "partial / still running", matrix.get("updated"), matrix.get("cycle")))
for k, v in meta.items():
    L.append("- %s: %s" % (k, v))
L.append("")

n_inv = len(inv)
n_cov = len(covered)
L.append("## Coverage\n")
L.append("- Route inventory (source router src/server, test modules excluded; POST /hook exists only in test sinks): **%d**" % n_inv)
L.append("- Inventory routes exercised at least once: **%d** (%.1f%%)" % (n_cov, 100.0 * n_cov / n_inv if n_inv else 0))
missing = [r for r in inv if r not in covered]
if missing:
    L.append("- Not exercised:")
    for m in missing: L.append("  - %s %s" % m)
cli_keys = sorted(k for k in by_route if k.startswith("CLI "))
L.append("- CLI subcommands exercised: %d (%s)" % (len(cli_keys), ", ".join(k[4:] for k in cli_keys)))
push = sorted(k for k in by_route if any(p in k for p in ("/events", "/ws", "/streams")))
L.append("- Push endpoints (SSE/WS) exercised: %s" % ", ".join(push))
L.append("")

L.append("## Pass / fail per check\n")
L.append("| check | node | pass | fail | soft | skip | last status | last case |")
L.append("|---|---|---|---|---|---|---|---|")
tot_p = tot_f = tot_s = tot_k = 0
for key in sorted(by_route):
    for r in by_route[key]:
        tot_p += r["pass"]; tot_f += r["fail"]; tot_s += r.get("soft", 0); tot_k += r.get("skip", 0)
        last = r.get("last") or {}
        L.append("| %s | %s | %d | %d | %d | %d | %s | %s |" % (key.replace("|", "\\|"), r.get("node"), r["pass"], r["fail"], r.get("soft", 0), r.get("skip", 0), last.get("status"), clean(last.get("test", ""), 120)))
L.append("")
L.append("Totals: %d passed, %d failed, %d soft failures, %d skipped, %d checks.\n" % (tot_p, tot_f, tot_s, tot_k, len(rows)))

L.append("## Failures\n")
bad = [k for k in sorted(by_route) if any(r["fail"] for r in by_route[k])]
if not bad:
    L.append("None.\n")
for k in bad:
    rs = by_route[k]
    f = sum(r["fail"] for r in rs); p = sum(r["pass"] for r in rs)
    evs = fails_by_key.get(k, [])
    L.append("### %s\n" % k)
    L.append("- failed %d, passed %d" % (f, p))
    seen = set()
    for e in evs:
        sig = (e.get("status"), str(e.get("detail"))[:200])
        if sig in seen: continue
        seen.add(sig)
        L.append("- node %s, cycle %s, status %s, case: %s" % (e.get("node"), e.get("cycle"), e.get("status"), e.get("test")))
        L.append("  - error: %s" % clean(e.get("detail")))
        L.append("  - repro: %s" % repro(k, e))
        if len(seen) >= 3: break
    L.append("")

for outcome, title in ((SOFT, "Soft failures"), (SKIP, "Skipped")):
    L.append("## %s\n" % title)
    for key, evs in sorted(events_by_outcome[outcome].items()):
        L.append("- %s: %d, last at cycle %s: %s" % (key, len(evs), evs[-1].get("cycle"), clean(evs[-1].get("detail"), 200)))
    if not events_by_outcome[outcome]: L.append("None.")
    L.append("")

L.append("## Store replication latency\n")
latency = load_lines("store-latency.jsonl")
hits = [r["latency_s"] for r in latency if r["ok"]]
if hits:
    L.append("%d reads, %d missed, median %.2f s, largest %.2f s, %d over 5 s.\n" % (len(latency), len(latency) - len(hits), median(hits), max(hits), sum(x > 5 for x in hits)))
else:
    L.append("%d reads, none replicated.\n" % len(latency) if latency else "No store-latency.jsonl.\n")

L.append("## Bounded-RSS assertion\n")
samples = load_lines("samples.jsonl")
verdicts = {}
if samples:
    L.append("Arm: %s. Metric: RssAnon + VmSwap, 60 s after each cycle. Limits are provisional.\n" % arm)
    wrong = sorted({str(s.get("allocator")) for s in samples if s.get("allocator")} - {ARM_ALLOCATOR.get(arm)})
    if wrong: L.append("**Void: samples report allocator %s, not the arm's.**\n" % ", ".join(wrong))
    L.append("| node | check | value | limit | result | note |")
    L.append("|---|---|---|---|---|---|")
    for key, limits in RSS_LIMITS.items():
        result = evaluate_bounded_rss([s for s in samples if s["key"] == key], limits)
        verdicts[key] = "FAIL" if wrong else result["verdict"]
        for c in result["checks"]:
            L.append("| %s | %s | %s | %.2f | %s | %s |" % (NAMES[key], c["check"], "" if c["value"] is None else "%.2f" % c["value"], c["limit"], {True: "pass", False: "FAIL", None: "no data"}[c["ok"]], c["note"]))
    L.append("")
    L.append("Verdict: %s\n" % ", ".join("%s %s" % (NAMES[k], v) for k, v in verdicts.items()))
    if arm == "glibc" and not wrong:
        control = "It fails the assertion, as it must." if "FAIL" in verdicts.values() else "The assertion is not decided yet." if "INCOMPLETE" in verdicts.values() else "**It passes the assertion, so the A/B run is void.**"
        L.append("This is the control arm. %s\n" % control)
else:
    L.append("Not evaluated: no samples.jsonl.\n")

L.append("## Resource trends\n")
rp = os.path.join(res, "resources.csv")
if os.path.exists(rp):
    per = defaultdict(list)
    for row in csv.DictReader(open(rp)):
        per[row["node"]].append(row)
    L.append("| node | samples | first RSS MB | last RSS MB | max RSS MB | RSS change MB | first threads | last threads | first fds | last fds | last peers |")
    L.append("|---|---|---|---|---|---|---|---|---|---|---|")
    allt = []
    for node, rs in sorted(per.items()):
        allt += [r["time_utc"] for r in rs]
        rs2 = [r for r in rs if r.get("rss_kb")]
        if not rs2:
            L.append("| %s | %d | not running | | | | | | | | |" % (node, len(rs))); continue
        rss = [float(r["rss_kb"]) / 1024 for r in rs2]
        L.append("| %s | %d | %.1f | %.1f | %.1f | %+.1f | %s | %s | %s | %s | %s |" % (node, len(rs2), rss[0], rss[-1], max(rss), rss[-1] - rss[0], rs2[0]["threads"], rs2[-1]["threads"], rs2[0]["fds"], rs2[-1]["fds"], rs2[-1]["peers"]))
    L.append("")
    if allt: L.append("Samples span %s to %s (UTC).\n" % (min(allt), max(allt)))
else:
    L.append("No resources.csv.\n")

log = os.path.join(res, "soak.log")
if os.path.exists(log):
    txt = open(log).read().splitlines()
    errs = []
    i = 0
    while i < len(txt):
        if "error" in txt[i].lower() or "Traceback" in txt[i]:
            block = [txt[i]]
            j = i + 1
            if "Traceback" in txt[i]:
                while j < len(txt) and not re.match(r"^\d{4}-", txt[j]):
                    block.append(txt[j]); j += 1
            errs.append(" / ".join(x.strip() for x in block))
            i = j
        else:
            i += 1
    L.append("## Harness log errors\n")
    L.append("\n".join("- %s" % clean(e, 400) for e in errs[:40]) if errs else "None.")
    L.append("")
open(out, "w").write("\n".join(L) + "\n")
rss = ("PASS" if set(verdicts.values()) == {"PASS"} else "FAIL" if "FAIL" in verdicts.values() else "INCOMPLETE") if verdicts else "NOT EVALUATED"
print("wrote", out, "coverage %d/%d" % (n_cov, n_inv), "failed", tot_f, "soft", tot_s, "bounded-rss", rss)
if args.enforce_rss and rss != "PASS":
    sys.exit(3)
