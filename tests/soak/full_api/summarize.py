#!/usr/bin/env python3
"""Summarise a soak results dir into SUMMARY.md.
usage: summarize.py <results_dir> <inventory_tsv> <out_md> [meta_json]
"""
import json, os, sys, csv, re
from collections import defaultdict

res, inv_path, out = sys.argv[1], sys.argv[2], sys.argv[3]
meta = json.load(open(sys.argv[4])) if len(sys.argv) > 4 and os.path.exists(sys.argv[4]) else {}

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
    if rt in invset:
        covered.setdefault(rt, []).append(key)

fails_by_key = defaultdict(list)
for e in events:
    if not e.get("ok"):
        fails_by_key[e["route"]].append(e)

PORTS = {"a": 18701, "b": 18702, "d": 18704}
NAMES = {"a": "soak-a-studio1", "b": "soak-b-studio1", "d": "soak-d-studio1"}

def repro(key, e):
    rt = route_of(key)
    node = e.get("node")
    if key.startswith("CLI "):
        return "on the VM: cd ~/soak/harness && X0X_HOME=~/soak-xx311/soak-a-studio1/home ~/soak/src/target/release/x0x --api http://127.0.0.1:18701 %s" % key[len("CLI x0x "):]
    if rt:
        meth, path = rt
        return "on the VM: curl -s -X %s -H \"Authorization: Bearer $(cat ~/soak-xx311/%s/data/api-token)\" -H 'Content-Type: application/json' http://127.0.0.1:%d%s  (fill path params as in the detail; case: %s)" % (meth, NAMES.get(node, "soak-a-studio1"), PORTS.get(node, 18701), path, e.get("test"))
    return "see events.jsonl for key %s" % key

def clean(s, n=500):
    return str(s)[:n].replace(chr(96), "'").replace("\n", " ").replace("|", "\\|")

L = []
done = os.path.exists(os.path.join(res, "DONE"))
L.append("# x0x full-API soak, 29-30 Dec 2026\n")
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
L.append("| check | node | pass | fail | last status | last case |")
L.append("|---|---|---|---|---|---|")
tot_p = tot_f = 0
for key in sorted(by_route):
    for r in by_route[key]:
        tot_p += r["pass"]; tot_f += r["fail"]
        last = r.get("last") or {}
        L.append("| %s | %s | %d | %d | %s | %s |" % (key.replace("|", "\\|"), r.get("node"), r["pass"], r["fail"], last.get("status"), clean(last.get("test", ""), 120)))
L.append("")
L.append("Totals: %d passed, %d failed, %d checks.\n" % (tot_p, tot_f, len(rows)))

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

L.append("## Resource trends (5-minute samples)\n")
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
print("wrote", out, "coverage %d/%d" % (n_cov, n_inv), "failed", tot_f)
