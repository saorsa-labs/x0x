#!/usr/bin/env python3
"""Unit tests for the full-API soak harness. No daemon and no socket: soak.req is replaced by a fake.

Run: python3 -B tests/soak/full_api/test_full_api_soak.py
"""
import csv
import functools
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from collections import defaultdict
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import helpers as h

AGENTS = {"a": "aa" * 32, "b": "bb" * 32, "d": "dd" * 32}


class FakeClock:
    def __init__(self):
        self.now = 0.0

    def clock(self):
        return self.now

    def sleep(self, secs):
        self.now += secs


class FakeDaemons:
    """Three daemons on one shared state. Stores and memberships replicate at once unless told otherwise."""

    def __init__(self, new_routes=False, clock=None, replicate_after=0.0):
        self.new_routes = new_routes
        self.clock = clock or FakeClock()
        self.replicate_after = replicate_after
        self.stores, self.joined, self.lists = {}, {}, set()
        self.members = defaultdict(set)
        self.calls = []
        self.serial = 0

    def new_id(self, kind):
        self.serial += 1
        return "%s-%d" % (kind, self.serial)

    def req(self, node, method, path, body=None, token="durable", timeout=30, headers=None, raw=False):
        self.calls.append((node, method, path, body, timeout))
        status, js = self.answer(node, method, path.split("?")[0], body or {})
        return status, js, 0.0

    def answer(self, node, method, path, body):
        parts = path.strip("/").split("/")
        if method == "GET" and path in ("/stores", "/task-lists", "/groups"):
            return 200, {"ok": True}
        if parts[0] == "stores":
            return self.store(node, method, parts[1:], body)
        if parts[0] == "task-lists":
            return self.task_list(method, parts[1:], body)
        if parts[0] == "groups":
            return self.group(node, method, parts[1:], body)
        if path == "/agent":
            return 200, {"agent_id": AGENTS[node], "machine_id": AGENTS[node], "user_id": "cc" * 32}
        if path == "/grants" or path.endswith("/renew"):
            grant = {"grant_id": self.new_id("grant")}
            if self.new_routes and path != "/grants":
                grant["supersedes"] = parts[1]
            return 200, {"ok": True, "grant": grant, "delivery": [{"delivered": True, "queued": False}]}
        if path == "/diagnostics/dm":
            return 200, {"filler": "x" * 5000}
        if path == "/diagnostics/gossip":
            return 200, {"subscribed_topics": [1, 2, 3], "pubsub_stages": {"outbound_by_topic": {"t": {}}}}
        if path == "/status":
            return 200, {"allocator": {"name": "jemalloc"}, "uptime_secs": 7}
        return 200, {"ok": True}

    def store(self, node, method, parts, body):
        if not parts:
            self.stores[body["topic"]] = {}
            self.joined[(node, body["topic"])] = 0.0
            return 201, {"ok": True, "id": body["topic"]}
        sid = parts[0]
        if len(parts) == 1:
            if not self.new_routes:
                return 404, {"_text": ""}
            if self.joined.pop((node, sid), None) is None:
                return 404, {"ok": False, "error": "store not found"}
            return 200, {"ok": True, "id": sid}
        if parts[1] == "join":
            if (node, sid) in self.joined:
                return 409, {"ok": False, "error": "store already joined"}
            self.joined[(node, sid)] = self.clock.now
            return 200, {"ok": True, "id": sid, **({"synced": True} if self.new_routes else {})}
        if (node, sid) not in self.joined:
            return 404, {"ok": False, "error": "store not found"}
        if parts[1] == "keys":
            return 200, {"ok": True, "keys": sorted(self.stores[sid])}
        if method == "PUT":
            self.stores[sid][parts[1]] = body["value"]
            return 200, {"ok": True}
        if method == "DELETE":
            self.stores[sid].pop(parts[1], None)
            return 200, {"ok": True}
        late = self.clock.now - self.joined[(node, sid)] < self.replicate_after and node != "a"
        if parts[1] not in self.stores[sid] or late:
            return 404, {"ok": False, "error": "key not found"}
        return 200, {"ok": True, "value": self.stores[sid][parts[1]]}

    def task_list(self, method, parts, body):
        if not parts:
            self.lists.add(body["topic"])
            return 201, {"ok": True, "id": body["topic"]}
        lid = parts[0].replace("%2F", "/")
        if method == "DELETE":
            if not self.new_routes:
                return 404, {"_text": ""}
            if lid not in self.lists:
                return 404, {"ok": False, "error": "task list not found"}
            self.lists.remove(lid)
            return 200, {"ok": True}
        if lid not in self.lists:
            return 404, {"ok": False, "error": "task list not found"}
        return 200, {"ok": True, "task_id": "t1"}

    def group(self, node, method, parts, body):
        if not parts:
            gid = self.new_id("group")
            self.members[gid].add(node)
            return 201, {"ok": True, "group_id": gid}
        gid = parts[0]
        if parts[-1] == "invite":
            return 200, {"ok": True, "invite": gid}
        if gid == "join":
            self.members[body["invite"]].add(node)
            return 200, {"ok": True}
        if parts[-1] == "open-join":
            self.members[gid].add(node)
            return 202, {"ok": True, "status": "requested"}
        if parts[-1] == "members" and method == "GET":
            return 200, {"members": [{"agent_id": AGENTS[n], "state": "active"} for n in sorted(self.members[gid])]}
        if parts[-1] == "join-status":
            return 200, {"membership_state": "active" if node in self.members[gid] else "none"}
        if len(parts) == 1 and method == "DELETE":
            if node == "a" and len(self.members[gid]) > 1:
                return 409, {"ok": False, "error": "last admin"}
            self.members[gid].discard(node)
            return 200, {"ok": True}
        return 200, {"ok": True}


class SoakCase(unittest.TestCase):
    def load(self, daemons, **conf):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        nodes = {k: {"name": "soak-%s-test" % k, "api": 1, "quic": 2} for k in AGENTS}
        path = self.root / "conf.json"
        path.write_text(json.dumps({"host": "t", "root": tmp.name, "bin": tmp.name, "primary": "a", "nodes": nodes, **conf}))
        spec = importlib.util.spec_from_file_location("soak_under_test", HERE / "soak.py")
        soak = importlib.util.module_from_spec(spec)
        with mock.patch.object(sys, "argv", ["soak.py", "--conf", str(path)]):
            spec.loader.exec_module(soak)
        for handle in (soak.EVENTS, soak.LOG, soak.SAMPLES, soak.SAMPLES_FULL, soak.DM_DIAGNOSTICS, soak.LATENCY):
            self.addCleanup(handle.close)
        soak.req = daemons.req
        soak.poll_until = functools.partial(h.poll_until, clock=daemons.clock.clock, sleep=daemons.clock.sleep)
        soak.cli = lambda *args, **kw: (0, "")
        soak.sse_probe = soak.ws_probe = lambda *args, **kw: (200, "")
        patcher = mock.patch.object(soak.time, "sleep", daemons.clock.sleep)
        patcher.start()
        self.addCleanup(patcher.stop)
        soak.discover_ids()
        soak.discover_capabilities()
        return soak

    def events(self, name="events.jsonl"):
        return [json.loads(line) for line in (self.root / "results" / name).read_text().splitlines()]

    def outcomes(self, route):
        return [h.outcome_of(e) for e in self.events() if e["route"] == route]


class FullCycle(SoakCase):
    def run_cycles(self, new_routes, count=2, **conf):
        daemons = FakeDaemons(new_routes)
        soak = self.load(daemons, **conf)
        for cycle in range(1, count + 1):
            soak.CYCLE = cycle
            soak.run_cycle()
        log = (self.root / "results" / "soak.log").read_text()
        self.assertFalse("Traceback" in log, log[log.find("Traceback"):][:1500])
        return daemons

    def test_current_main_skips_absent_routes_and_retains_one_store_and_one_list(self):
        daemons = self.run_cycles(new_routes=False)
        for route in ("DELETE /stores/:id", "DELETE /task-lists/:id", "POST /stores/:id/join (wait_ms)", "POST /grants/:id/renew (supersedes)"):
            self.assertEqual(self.outcomes(route), ["skip", "skip"], route)
        self.assertEqual((len(daemons.stores), len(daemons.lists)), (1, 1))
        self.assertEqual(self.outcomes("E2E store value replicated to peer"), ["pass", "pass"])

    def test_new_routes_are_exercised_and_leave_nothing_behind(self):
        daemons = self.run_cycles(new_routes=True)
        for route, count in (("DELETE /stores/:id", 4), ("DELETE /task-lists/:id", 2), ("POST /stores/:id/join (wait_ms)", 2), ("POST /grants/:id/renew (supersedes)", 2)):
            self.assertEqual(self.outcomes(route), ["pass"] * count, route)
        self.assertEqual({sid for _, sid in daemons.joined}, {s for s in daemons.stores if "throwaway" not in s})
        self.assertEqual(len(daemons.lists), 1)

    def test_fresh_mode_keeps_the_xx311_load_of_one_store_per_cycle(self):
        daemons = self.run_cycles(new_routes=False, object_mode="fresh")
        self.assertEqual(len(daemons.stores), 2)

    def test_member_leaves_before_the_owner_deletes_so_no_group_is_left(self):
        daemons = self.run_cycles(new_routes=False)
        self.assertEqual(self.outcomes("DELETE /groups/:id (member leaves)"), ["pass"] * 4)
        self.assertEqual(self.outcomes("DELETE /groups/:id (owner deletes)"), ["pass"] * 4)
        self.assertEqual([c for c in daemons.calls if c[0] == "a" and c[1] == "DELETE" and len(daemons.members.get(c[2].split("/")[-1], ())) > 1], [])

    def test_grant_calls_outlast_the_daemons_own_30_s_deadline(self):
        daemons = self.run_cycles(new_routes=False, count=1)
        timeouts = [t for _, m, p, _, t in daemons.calls if m == "POST" and (p == "/grants" or p.endswith("/renew"))]
        self.assertEqual(timeouts, [45, 45])


class Replication(SoakCase):
    def replicate(self, delay):
        soak = self.load(FakeDaemons(replicate_after=delay))
        soak.stores_files_flow()
        return self.outcomes("E2E store value replicated to peer"), self.events("store-latency.jsonl")[0]

    def test_a_value_later_than_the_old_3_s_sleep_still_passes(self):
        outcomes, latency = self.replicate(4.0)
        self.assertEqual(outcomes, ["pass"])
        self.assertAlmostEqual(latency["latency_s"], 4.0, delta=0.5)

    def test_a_value_later_than_5_s_is_flagged_not_failed(self):
        self.assertEqual(self.replicate(12.0)[0], ["soft"])

    def test_a_value_that_misses_30_s_fails(self):
        outcomes, latency = self.replicate(1000.0)
        self.assertEqual((outcomes, latency["ok"]), (["fail"], False))


class Sampling(SoakCase):
    def test_dm_diagnostics_are_stored_whole_and_every_csv_row_matches_the_header(self):
        soak = self.load(FakeDaemons())
        soak.sample(cycle_end=soak.time.time())
        self.assertEqual(len(self.events("diagnostics-dm.jsonl")[0]["body"]["filler"]), 5000)
        with open(self.root / "results" / "resources.csv") as f:
            rows = list(csv.DictReader(f))
        self.assertEqual(len(rows), 3)
        self.assertTrue(all(None not in r and None not in r.values() for r in rows))
        self.assertEqual((rows[0]["subscribed_topics"], rows[0]["wire_topics"], rows[0]["allocator"]), ("3", "1", "jemalloc"))


class Guards(SoakCase):
    def preflight(self, binary, **conf):
        soak = self.load(FakeDaemons(), **conf)
        (self.root / "x0xd").write_bytes(binary)
        soak.preflight()

    def test_preflight_accepts_the_matching_arm(self):
        self.preflight(b"x0xd")

    def test_preflight_refuses_a_jemalloc_daemon_in_the_glibc_arm(self):
        with self.assertRaisesRegex(SystemExit, "needs 'system'"):
            self.preflight(b"x0xd", arm="glibc")

    def test_preflight_refuses_a_heap_profiling_binary(self):
        with self.assertRaisesRegex(SystemExit, "profile-heap"):
            self.preflight(b"..dhat-heap-..")

    def test_the_main_daemon_name_is_refused(self):
        with self.assertRaisesRegex(SystemExit, "soak-"):
            self.load(FakeDaemons(), nodes={"a": {"name": "x0x", "api": 1, "quic": 2}})

    def test_node_sh_refuses_the_main_daemon_name(self):
        run = subprocess.run(["bash", str(HERE / "node.sh"), "stop", "x0x", "1", "2"], capture_output=True, text=True)
        self.assertEqual(run.returncode, 2, run.stderr)

    def test_the_cli_gets_the_daemons_data_dir_as_its_home(self):
        body = re.search(r"def cli\(.*?\n\ndef ", (HERE / "soak.py").read_text(), re.S).group()
        self.assertIn('"X0X_HOME": os.path.join(n.dir, "data")', body)


class Helpers(unittest.TestCase):
    def test_queued_and_refused_grants_are_soft_but_a_lost_one_fails(self):
        def answer(**row):
            return {"delivery": [{"error": "e", **row}]}
        self.assertEqual(h.grant_outcome(200, answer(delivered=True, queued=False))[0], "pass")
        self.assertEqual(h.grant_outcome(200, answer(delivered=False, queued=True))[0], "soft")
        self.assertEqual(h.grant_outcome(200, answer(delivered=False, queued=False))[0], "fail")
        self.assertEqual(h.grant_outcome(507, {"code": "recipient_store_full"}), ("soft", "recipient refused: recipient_store_full"))
        self.assertEqual(h.grant_outcome(0, {"_exc": "timed out"})[0], "fail")

    def test_an_unrouted_404_is_not_mistaken_for_a_handler(self):
        self.assertFalse(h.route_present(404, {"_text": ""}))
        self.assertFalse(h.route_present(405, {"_text": ""}))
        self.assertFalse(h.route_present(401, {"error": "unauthorized"}))
        self.assertTrue(h.route_present(404, {"ok": False, "error": "store not found"}))

    def test_proc_kb_reads_status_and_smaps_rollup(self):
        text = "Name:\tx0xd\n55d0-7ffc ---p 00000000 00:00 0  [rollup]\nRssAnon:\t  123 kB\nVmSwap:\t0 kB\nThreads:\t9\n"
        self.assertEqual(h.proc_kb(text), {"RssAnon": 123, "VmSwap": 0})


def samples(slope=0.0, cycles=41, topic_slope=0.0, step_after=None, step=0.0, restarted=False):
    out = []
    for c in range(1, cycles + 1):
        uptime = 60 + c * 180
        mb = 200 + slope * c + (step if step_after is not None and uptime > step_after else 0)
        out.append({"cycle": c, "pid": 1, "uptime_s": 70 if restarted else uptime, "rss_anon_kb": mb * 1024, "vm_swap_kb": 0,
                    "restarted": int(restarted), "subscribed_topics": 50 + topic_slope * c})
    return out


class BoundedRss(unittest.TestCase):
    def check(self, node, rows):
        result = h.evaluate_bounded_rss(rows, h.RSS_LIMITS[node])
        return result["verdict"], {c["check"]: c["ok"] for c in result["checks"]}

    def test_a_flat_run_passes_on_every_node(self):
        self.assertEqual(self.check("a", samples())[0], "PASS")
        self.assertEqual(self.check("b", samples())[0], "PASS")
        self.assertEqual(self.check("d", samples(restarted=True))[0], "PASS")

    def test_the_xx311_control_slopes_fail(self):
        for node, slope in (("a", 16.0), ("b", 5.7), ("d", 2.2)):
            self.assertEqual(self.check(node, samples(slope, restarted=node == "d"))[0], "FAIL", node)

    def test_a_short_run_is_incomplete_never_a_pass(self):
        self.assertEqual(self.check("a", samples(cycles=20))[0], "INCOMPLETE")
        self.assertEqual(self.check("a", [])[0], "INCOMPLETE")

    def test_a_step_hidden_by_the_card_pass_exclusion_is_still_caught(self):
        verdict, checks = self.check("a", samples(step_after=3500, step=20))
        self.assertEqual(verdict, "FAIL")
        self.assertIs(checks["held after a card pass, MB"], False)
        self.assertIs(checks["largest rise over cycle 10, MB"], True)

    def test_swap_counts_as_held_memory(self):
        rows = samples()
        for s in rows:
            s["vm_swap_kb"] = s["cycle"] * 5 * 1024
        self.assertEqual(self.check("a", rows)[0], "FAIL")

    def test_topic_growth_fails_on_its_own(self):
        verdict, checks = self.check("b", samples(topic_slope=3))
        self.assertEqual((verdict, checks["subscribed topics per cycle"]), ("FAIL", False))

    def test_an_unplanned_restart_makes_the_slope_incomparable(self):
        rows = samples()
        for s in rows[25:]:
            s["pid"] = 2
        self.assertEqual(self.check("a", rows)[0], "INCOMPLETE")


class Summary(unittest.TestCase):
    def summarise(self, slope, *flags):
        with tempfile.TemporaryDirectory() as tmp:
            res = Path(tmp)
            (res / "matrix.json").write_text(json.dumps({"updated": "t", "cycle": 41, "rows": [
                {"route": "DELETE /stores/:id", "node": "a", "pass": 0, "fail": 0, "soft": 0, "skip": 1, "last": None}]}))
            (res / "events.jsonl").write_text(json.dumps({"route": "DELETE /stores/:id", "ok": False, "outcome": "skip", "cycle": 1, "detail": "route absent on this build"}) + "\n")
            (res / "preflight.json").write_text(json.dumps({"arm": "jemalloc"}))
            (res / "inv.tsv").write_text("DELETE\t/stores/:id\tx\n")
            rows = [dict(s, key=k, allocator="jemalloc") for k in "abd" for s in samples(slope, restarted=k == "d")]
            (res / "samples.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
            run = subprocess.run([sys.executable, "-B", str(HERE / "summarize.py"), tmp, str(res / "inv.tsv"), str(res / "S.md"), *flags], capture_output=True, text=True)
            return run, (res / "S.md").read_text() if (res / "S.md").exists() else run.stderr

    def test_an_rss_failure_is_reported_but_fails_the_run_only_when_enforced(self):
        run, text = self.summarise(5.0)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("soak-a-studio1 FAIL", text)
        self.assertEqual(self.summarise(5.0, "--enforce-rss")[0].returncode, 3)
        self.assertEqual(self.summarise(0.0, "--enforce-rss")[0].returncode, 0)

    def test_a_skipped_route_is_listed_with_its_reason_and_not_counted_as_covered(self):
        _, text = self.summarise(0.0)
        self.assertIn("route absent on this build", text)
        self.assertIn("exercised at least once: **0**", text)


if __name__ == "__main__":
    unittest.main()
