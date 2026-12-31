#!/usr/bin/env python3
"""Unit tests for the full-API soak harness. No daemon and no socket: soak.req is replaced by a fake.

Run: python3 -B tests/soak/full_api/test_full_api_soak.py
"""
import base64
import csv
import functools
import importlib.util
import io
import json
import os
import shlex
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

    def __init__(self, new_routes=False, clock=None, replicate_after=0.0, seat_after=0.0, member_seat_after=0.0, join_answer=None, renew_answer=None,
                 lose_dms=False, answers=None):
        self.new_routes = new_routes
        self.clock = clock or FakeClock()
        self.replicate_after = replicate_after
        self.seat_after = seat_after
        self.member_seat_after = member_seat_after
        self.join_answer, self.renew_answer = join_answer, renew_answer
        self.lose_dms, self.answers = lose_dms, answers or {}
        self.history = defaultdict(list)
        self.withdrawn = set()
        self.forgotten = set()
        self.group_names, self.seated_at, self.member_seated_at = {}, {}, {}
        self.stores, self.joined, self.lists = {}, {}, set()
        self.members = defaultdict(set)
        self.calls = []
        self.serial = 0

    def new_id(self, kind):
        self.serial += 1
        return "%s-%d" % (kind, self.serial)

    def req(self, node, method, path, body=None, token="durable", timeout=30, headers=None, raw=False):
        self.calls.append((node, method, path, body, timeout))
        if path.startswith("/history/search?q="):
            return 200, {"ok": True, "records": self.search(node, path.split("=", 1)[1])}, 0.0
        status, js = self.answers.get((method, path)) or self.answer(node, method, path.split("?")[0], body or {}, token=token)
        return status, js, 0.0

    def search(self, node, needle):
        return [r for r in self.history[node] if needle in base64.b64decode(r["payload"]).decode()]

    def direct_send(self, node, body):
        receiver = next(k for k, agent in AGENTS.items() if agent == body["agent_id"])
        row = {"author_agent": AGENTS[node], "payload": body["payload"]}
        self.history[node].append({**row, "direction": "Outbound"})
        if not self.lose_dms:
            self.history[receiver].append({**row, "direction": "Inbound"})
        return 200, {"ok": True}

    def answer(self, node, method, path, body, token="durable"):
        parts = path.strip("/").split("/")
        if method == "GET" and path in ("/stores", "/task-lists", "/groups"):
            return 200, {"ok": True}
        if parts[0] == "stores":
            return self.store(node, method, parts[1:], body)
        if parts[0] == "task-lists":
            return self.task_list(method, parts[1:], body)
        if parts[0] == "groups":
            return self.group(node, method, parts[1:], body, token=token)
        if parts[0] == "mls":
            return self.mls(method, parts[1:])
        if path == "/direct/send":
            return self.direct_send(node, body)
        if path == "/agent":
            return 200, {"agent_id": AGENTS[node], "machine_id": AGENTS[node], "user_id": "cc" * 32}
        if self.renew_answer and path.endswith("/renew"):
            return self.renew_answer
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
        sid = parts[0].replace("%2F", "/")
        if len(parts) == 1:
            if not self.new_routes:
                return 404, {"_text": ""}
            if self.joined.pop((node, sid), None) is None:
                return 404, {"ok": False, "error": "store not found"}
            return 200, {"ok": True, "id": sid}
        if parts[1] == "join" and self.join_answer and "wait_ms" in body:
            return self.join_answer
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

    def seat(self, gid, node):
        self.members[gid].add(node)
        self.forgotten.discard((node, gid))
        self.seated_at[(gid, node)] = self.clock.now + self.seat_after
        self.member_seated_at[(gid, node)] = self.clock.now + self.seat_after + self.member_seat_after

    def members_seen_by_owner(self, gid):
        return [n for n in sorted(self.members[gid]) if self.seated_at.get((gid, n), 0.0) <= self.clock.now]

    def members_seen_by(self, node, gid):
        if node == "a":
            return self.members_seen_by_owner(gid)
        return [n for n in sorted(self.members[gid])
                if (self.member_seated_at if n == node else self.seated_at).get((gid, n), 0.0) <= self.clock.now]

    def group(self, node, method, parts, body, token="durable"):
        if not parts:
            gid = self.new_id("group")
            self.members[gid].add(node)
            self.group_names[gid] = body["name"]
            return 201, {"ok": True, "group_id": gid}
        gid = parts[0]
        if parts[-1] == "invite":
            return 200, {"ok": True, "invite": gid}
        if gid == "join":
            self.seat(body["invite"], node)
            return 200, {"ok": True}
        if parts[-1] == "open-join":
            self.seat(gid, node)
            return 202, {"ok": True, "status": "requested"}
        if parts[-1] == "members" and method == "GET":
            if (node, gid) in self.forgotten:
                return 404, {"ok": False, "error": "group not found"}
            return 200, {"members": [{"agent_id": AGENTS[n], "state": "active"} for n in self.members_seen_by(node, gid)]}
        if parts[-1] == "join-status":
            if (node, gid) in self.forgotten:
                return 404, {"ok": False, "error": "group not found"}
            return 200, {"membership_state": "active" if node in self.members_seen_by(node, gid) else "none"}
        if parts[-1] == "withdraw":
            self.withdrawn.add(gid)
            self.members[gid].clear()
            return 200, {"ok": True}
        if parts[-1] == "stores" and method == "POST":
            topic = f"x0x/group/{gid}/kv/{body.get('name', 'soak')}"
            self.stores[topic] = {}
            self.joined[(node, topic)] = 0.0
            return 201, {"ok": True, "id": topic, "store_id": "ee" * 32, "topic": topic}
        if len(parts) == 1 and method == "DELETE":
            if gid in self.withdrawn:
                return 409, {"ok": False, "error": "group is withdrawn"}
            if (node, gid) in self.forgotten:
                return 404, {"ok": False, "error": "group not found"}
            if node == "a" and len(self.members_seen_by_owner(gid)) > 1:
                return 409, {"ok": False, "error": "last admin"}
            if node != "a" and node not in self.members_seen_by(node, gid):
                if token != "durable":
                    return 403, {"ok": False, "error": "durable token required", "reason": "durable_token_required"}
                self.forgotten.add((node, gid))
                return 200, {"ok": True, "left": self.group_names.get(gid, gid), "local_only": True, "forgotten": True}
            self.members[gid].discard(node)
            return 200, {"ok": True}
        return 200, {"ok": True}

    def mls(self, method, parts):
        if parts == ["groups"] and method == "POST":
            self.mls_created = getattr(self, "mls_created", 0) + 1
            return 201, {"ok": True, "group_id": f"mls-{self.mls_created}"}
        if len(parts) >= 3 and parts[2] in ("encrypt", "decrypt", "welcome"):
            return 410, {"ok": False, "error": "gone"}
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
        self.real_cli = soak.cli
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
        non_group_stores = [s for s in daemons.stores if not s.startswith("x0x/group/")]
        self.assertEqual((len(non_group_stores), len(daemons.lists)), (1, 1))
        self.assertEqual(self.outcomes("E2E store value replicated to peer"), ["pass", "pass"])

    def test_new_routes_are_exercised_and_leave_nothing_behind(self):
        daemons = self.run_cycles(new_routes=True)
        for route, count in (("DELETE /stores/:id", 4), ("DELETE /task-lists/:id", 2), ("POST /stores/:id/join (wait_ms)", 2), ("POST /grants/:id/renew (supersedes)", 2)):
            self.assertEqual(self.outcomes(route), ["pass"] * count, route)
        self.assertEqual({sid for _, sid in daemons.joined}, {s for s in daemons.stores if "throwaway" not in s and not s.startswith("x0x/group/")})
        self.assertEqual(len(daemons.lists), 1)
        self.assertEqual(self.outcomes("POST /mls/groups"), ["pass"])
        self.assertEqual(self.outcomes("GET /mls/groups/:id"), ["pass", "pass"])
        self.assertEqual(self.outcomes("POST /mls/groups/:id/encrypt"), ["pass", "pass"])

    def test_fresh_mode_keeps_the_xx311_load_of_one_store_per_cycle(self):
        daemons = self.run_cycles(new_routes=False, object_mode="fresh")
        non_group_stores = [s for s in daemons.stores if not s.startswith("x0x/group/")]
        self.assertEqual(len(non_group_stores), 2)

    def test_fresh_mode_with_delete_routes_cleans_up_stores_lists_and_reuses_mls_group(self):
        daemons = self.run_cycles(new_routes=True, object_mode="fresh")
        self.assertEqual(daemons.joined, {})
        self.assertEqual(daemons.lists, set())
        self.assertEqual(self.outcomes("POST /mls/groups"), ["pass"])
        self.assertEqual(self.outcomes("GET /mls/groups/:id"), ["pass", "pass"])
        self.assertEqual(self.outcomes("POST /mls/groups/:id/members"), ["pass", "pass"])
        self.assertEqual(self.outcomes("DELETE /mls/groups/:id/members/:agent_id"), ["pass", "pass"])
        for retired in ("encrypt", "decrypt", "welcome"):
            self.assertEqual(self.outcomes(f"POST /mls/groups/:id/{retired}"), ["pass", "pass"])

    def test_member_leaves_before_the_owner_deletes_so_no_group_is_left(self):
        daemons = self.run_cycles(new_routes=False)
        self.assertEqual(self.outcomes("DELETE /groups/:id (member leaves)"), ["pass"] * 6)
        self.assertEqual(self.outcomes("DELETE /groups/:id (owner deletes)"), ["pass"] * 6)
        self.assertEqual({gid: m for gid, m in daemons.members.items() if m}, {})
        self.assertEqual([c for c in daemons.calls if c[0] == "a" and c[1] == "DELETE" and len(daemons.members.get(c[2].split("/")[-1], ())) > 1], [])

    def test_a_slow_join_still_leaves_no_group_behind(self):
        daemons = FakeDaemons(seat_after=12.0)
        self.load(daemons).groups_flow()
        left = {name: daemons.members[gid] for gid, name in daemons.group_names.items() if name.startswith(("soak-secure-", "soak-open-"))}
        self.assertEqual(list(left.values()), [set(), set()], left)
        for route in ("E2E invite join reaches owner", "E2E open-join reaches owner"):
            self.assertEqual(self.outcomes(route), ["pass"], route)

    def test_a_lagging_member_replica_waits_for_its_own_seat_before_deleting(self):
        daemons = FakeDaemons(seat_after=2.0, member_seat_after=10.0)
        self.load(daemons).groups_flow()
        self.assertEqual(self.outcomes("DELETE /groups/:id (member leaves)"), ["pass"] * 3)
        self.assertEqual(self.outcomes("E2E group leave reaches owner"), ["pass"] * 3)
        self.assertEqual(self.outcomes("DELETE /groups/:id (owner deletes)"), ["pass"] * 3)
        self.assertEqual(daemons.forgotten, set())
        self.assertEqual({gid: m for gid, m in daemons.members.items() if m}, {})

    def test_member_leaves_never_deletes_before_the_members_own_seat_is_active(self):
        daemons = FakeDaemons(member_seat_after=100.0)
        soak = self.load(daemons)
        _, created, _ = daemons.req("a", "POST", "/groups", {"name": "lagging"})
        gid = created["group_id"]
        daemons.seat(gid, "b")
        soak.member_leaves(gid, "b", "a", "lagging")
        self.assertEqual(self.outcomes("DELETE /groups/:id (member leaves)"), ["fail"])
        self.assertEqual(self.outcomes("E2E group leave reaches owner"), ["skip"])
        self.assertEqual([c for c in daemons.calls if c[0] == "b" and c[1] == "DELETE"], [])
        self.assertEqual(daemons.forgotten, set())
        st, js, _ = daemons.req("b", "DELETE", f"/groups/{gid}")
        self.assertEqual((st, js.get("forgotten")), (200, True))
        self.assertEqual(daemons.req("b", "DELETE", f"/groups/{gid}")[0], 404)
        self.assertEqual(daemons.req("a", "DELETE", f"/groups/{gid}")[0], 409)

    def test_member_leaves_fails_immediately_on_a_forgotten_response(self):
        daemons = FakeDaemons(answers={("DELETE", "/groups/group-1"): (200, {"ok": True, "left": "g", "local_only": True, "forgotten": True})})
        soak = self.load(daemons)
        _, created, _ = daemons.req("a", "POST", "/groups", {"name": "g"})
        gid = created["group_id"]
        self.assertEqual(gid, "group-1")
        daemons.seat(gid, "b")
        soak.member_leaves(gid, "b", "a", "forgotten")
        self.assertEqual(self.outcomes("DELETE /groups/:id (member leaves)"), ["fail"])
        self.assertEqual(self.outcomes("E2E group leave reaches owner"), ["skip"])
        self.assertEqual(len([c for c in daemons.calls if c[0] == "b" and c[1] == "DELETE" and c[2] == f"/groups/{gid}"]), 1)

    def test_grant_calls_outlast_the_daemons_own_30_s_deadline(self):
        daemons = self.run_cycles(new_routes=False, count=1)
        timeouts = [t for _, m, p, _, t in daemons.calls if m == "POST" and (p == "/grants" or p.endswith("/renew"))]
        self.assertEqual(timeouts, [45, 45])


class DmDelivery(SoakCase):
    ROUTE = "E2E DM delivered to peer history"

    def deliver(self, **kw):
        soak = self.load(FakeDaemons(**kw))
        soak.CYCLE = 1
        soak.dm_flow("a")
        return self.outcomes(self.ROUTE)

    def test_a_delivered_dm_passes_for_every_receiver(self):
        self.assertEqual(self.deliver(), ["pass", "pass"])

    def test_a_dm_that_was_sent_with_200_but_never_arrived_fails(self):
        self.assertEqual(self.deliver(lose_dms=True), ["fail", "fail"])
        self.assertEqual(self.outcomes("POST /direct/send"), ["pass", "pass"])

    def test_a_refused_send_is_not_reported_as_a_lost_dm(self):
        self.assertEqual(self.deliver(answers={("POST", "/direct/send"): (503, {"error": "e"})}), ["skip", "skip"])

    def test_only_the_exact_inbound_message_of_the_sender_counts(self):
        def body(text="soak cycle 1 a -> b", agent="aa", direction="Inbound"):
            return {"records": [{"payload": base64.b64encode(text.encode()).decode(), "author_agent": agent, "direction": direction}]}
        def found(js):
            return h.history_has_dm(js, "aa", "soak cycle 1 a -> b")
        self.assertTrue(found(body()))
        for other in (body("soak cycle 10 a -> b"), body("soak cycle 1 b -> a"), body(agent="bb"), body(direction="Outbound"), {"ok": True}, ["odd"]):
            self.assertFalse(found(other), other)


class RecordedResults(SoakCase):
    PAIR = ("POST", "/auth/pair"), (200, {"pairing_id": "p", "code": "123456"})

    def approve(self, status):
        self.load(FakeDaemons(answers=dict([self.PAIR, (("POST", "/auth/pair/approve"), (status, {}))]))).auth_negatives("a")
        return [(h.outcome_of(e), e["status"]) for e in self.events() if e["route"] == "POST /auth/pair/approve"]

    def test_the_pairing_approval_is_recorded_once_with_its_own_status(self):
        self.assertEqual(self.approve(200), [("pass", 200)])

    def test_a_failed_pairing_approval_fails(self):
        self.assertEqual(self.approve(500), [("fail", 500)])

    def test_a_rider_delete_that_is_not_sent_is_a_skip(self):
        daemons = FakeDaemons()
        soak = self.load(daemons)
        soak.RIDER["token"] = "t"
        daemons.answers[("GET", "/owner/riders")] = (200, {"riders": [{"id": 7, "label": soak.RIDER["label"]}]})
        for cycle, outcome in ((1, "skip"), (10, "pass")):
            soak.CYCLE = cycle
            soak.rider_flow()
            self.assertEqual(self.outcomes("DELETE /owner/riders/:id")[-1], outcome)
            self.assertEqual(any(c[1:3] == ("DELETE", "/owner/riders/7") for c in daemons.calls), outcome == "pass")

    def restarted(self, pid_after):
        soak = self.load(FakeDaemons())
        soak.CYCLE = 2
        pids = {"d": 10}
        def node_sh(action, node):
            if action == "start":
                pids[node] = pid_after
            return True
        soak.node_sh = node_sh
        with mock.patch.object(soak.Node, "pid", lambda node: pids.get(node.key)):
            soak.restart_check()
        return soak.STATE["restarted"]

    def test_only_a_changed_pid_counts_as_a_restart(self):
        self.assertEqual(self.restarted(11), {"d"})
        self.assertEqual(self.restarted(10), set())
        self.assertEqual(self.restarted(None), set())


class OddResponses(SoakCase):
    ROUTE = "POST /grants/:id/renew (supersedes)"

    def renew(self, status, body):
        self.load(FakeDaemons(renew_answer=(status, body))).misc_flow()
        return [(h.outcome_of(e), e["status"]) for e in self.events() if e["route"] == self.ROUTE]

    def test_a_renewal_records_its_own_status(self):
        self.assertEqual(self.renew(201, {"grant": {"supersedes": "grant-1"}}), [("pass", 201)])

    def test_a_renewal_without_a_grant_is_recorded(self):
        self.assertEqual(self.renew(200, ["odd"]), [("fail", 200)])

    def test_a_refused_renewal_is_a_skip(self):
        self.assertEqual(self.renew(507, {"error": "full"}), [("skip", 507)])

    def join(self, status, body):
        self.load(FakeDaemons(new_routes=True, join_answer=(status, body))).throwaway_store_flow("a", "b")
        return self.outcomes("POST /stores/:id/join (wait_ms)"), self.outcomes("E2E store value replicated to peer")

    def test_a_failed_store_join_is_not_followed_by_a_replication_check(self):
        self.assertEqual(self.join(500, ["odd"]), (["fail"], []))

    def test_a_store_join_answer_that_is_not_an_object_does_not_raise(self):
        self.assertEqual(self.join(200, ["odd"])[0], ["skip"])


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
        soak = self.load(FakeDaemons())
        done = subprocess.CompletedProcess([], 0, "out", "")
        with mock.patch.object(soak.subprocess, "run", return_value=done) as run:
            self.assertEqual(self.real_cli("b", ["status"]), (0, "out"))
        self.assertEqual(run.call_args.kwargs["env"]["X0X_HOME"], str(self.root / "soak-b-test" / "data"))
        self.assertEqual(run.call_args.args[0][-1], "status")

    def test_node_sh_validates_its_arguments(self):
        for args in ((), ("stop", "soak-a"), ("stopp", "soak-a", "1", "2"), ("stop", "soak-../x", "1", "2"), ("stop", "soak-a", "1", "x")):
            run = subprocess.run(["bash", str(HERE / "node.sh"), *args], capture_output=True, text=True)
            self.assertEqual(run.returncode, 2, (args, run.stderr))
            self.assertIn("usage: node.sh", run.stderr)


STUBS = {
    "ssh": 'for last; do :; done\nexec bash -c "$last"\n',
    "limactl": """shift 3
if [ "$1" = tar ]; then mkdir -p "$STUB/results"; exec tar -C "$STUB" -czf - results; fi
if [ "$1" = bash ]; then
  printf '%s\\0' "$3" >> "$STUB/vm-commands"
  case $3 in *"tar -czf"*)
    [ -z "${LOGS_FAIL:-}" ] || exit 1
    mkdir -p "$STUB/soak-a-studio1"; echo daemon-log > "$STUB/soak-a-studio1/x0xd.log"
    exec tar -C "$STUB" -czf - soak-a-studio1/x0xd.log ;;
  esac
fi
""",
    "python3": 'printf "%s\\n" "$@" > "$STUB/summarize-args"\n',
    "ps": "exit 0\n",
}


class Collect(unittest.TestCase):
    """collect.sh with ssh, limactl, ps and python3 stubbed: nothing leaves this machine."""

    def collect(self, *args, returncode=0, **env):
        with tempfile.TemporaryDirectory() as tmp:
            for name, body in STUBS.items():
                stub = Path(tmp) / "bin" / name
                stub.parent.mkdir(exist_ok=True)
                stub.write_text("#!/usr/bin/env bash\n" + body)
                stub.chmod(0o755)
            base = {k: v for k, v in os.environ.items() if k != "ENFORCE_RSS"}
            env = {**base, "PATH": tmp + "/bin:" + os.environ["PATH"], "STUB": tmp, "DEST": tmp + "/dest", **env}
            run = subprocess.run(["bash", str(HERE / "collect.sh"), *args], capture_output=True, text=True, env=env)
            self.assertEqual(run.returncode, returncode, run.stderr)
            self.log = Path(tmp) / "dest/logs/soak-a-studio1/x0xd.log"
            self.log = self.log.read_text() if self.log.exists() else None
            if not (Path(tmp) / "vm-commands").exists():
                return [], []
            commands = (Path(tmp) / "vm-commands").read_text().split("\0")[:-1]
            return commands, (Path(tmp) / "summarize-args").read_text().split("\n")

    def test_no_process_pattern_matches_the_shell_that_runs_it(self):
        commands, _ = self.collect("--force")
        patterns = []
        for command in commands:
            words = shlex.split(command.replace(";", " ; "))
            for i, word in enumerate(words):
                if word in ("pgrep", "pkill"):
                    self.assertRegex(words[i + 1], "^-a?f$")
                    patterns.append(words[i + 2])
                    self.assertIsNone(re.search(words[i + 2], "bash -lc " + command), command)
        self.assertEqual(len(patterns), 4, patterns)
        for pattern in patterns[:2]:
            self.assertRegex("python3 soak.py --conf conf-vm.json", pattern)
        self.assertRegex("bash ./node.sh restart soak-a-studio1 18701 18801", patterns[2])

    def test_an_unknown_mode_is_refused_before_anything_runs(self):
        for args in (("--no-tearddown",), ("--force", "--no-teardown")):
            self.assertEqual(self.collect(*args, returncode=2)[0], [])

    def test_teardown_pulls_the_daemon_logs_before_it_deletes_them(self):
        commands, _ = self.collect("--force")
        pull = next(i for i, c in enumerate(commands) if "x0xd.log" in c)
        remove = next(i for i, c in enumerate(commands) if "rm -rf" in c)
        self.assertLess(pull, remove)
        self.assertEqual(self.log, "daemon-log\n")

    def test_scratch_data_is_kept_when_the_logs_cannot_be_pulled(self):
        commands, _ = self.collect("--force", returncode=1, LOGS_FAIL="1")
        self.assertFalse([c for c in commands if "rm -rf" in c])

    def test_enforcement_needs_enforce_rss_to_be_1(self):
        for env, enforced in (({}, False), ({"ENFORCE_RSS": ""}, False), ({"ENFORCE_RSS": "0"}, False), ({"ENFORCE_RSS": "1"}, True)):
            self.assertEqual("--enforce-rss" in self.collect("--no-teardown", **env)[1], enforced, env)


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

    def test_file_contains_finds_a_needle_split_across_chunks(self):
        for chunk in range(1, 12):
            self.assertTrue(h.file_contains(io.BytesIO(b"..dhat-heap.."), b"dhat-heap", chunk), chunk)
            self.assertFalse(h.file_contains(io.BytesIO(b"..dhat-hea..p"), b"dhat-heap", chunk), chunk)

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


    def test_a_restart_just_after_the_base_cycle_makes_the_run_incomparable(self):
        rows = samples()
        for s in rows[10:]:
            s["pid"] = 2
        verdict, checks = self.check("a", rows)
        self.assertEqual((verdict, checks["largest rise over cycle 10, MB"]), ("INCOMPLETE", None))

    def test_sample_order_does_not_matter(self):
        rows = samples(step_after=3500, step=20)
        self.assertEqual(self.check("a", rows[::-1]), self.check("a", rows))


class Summary(unittest.TestCase):
    def summarise(self, slope, *flags, arm="jemalloc", allocator="jemalloc"):
        with tempfile.TemporaryDirectory() as tmp:
            res = Path(tmp)
            (res / "matrix.json").write_text(json.dumps({"updated": "t", "cycle": 41, "rows": [
                {"route": "DELETE /stores/:id", "node": "a", "pass": 0, "fail": 0, "soft": 0, "skip": 1, "last": None},
                {"route": "CLI x0x status", "node": "a", "pass": 0, "fail": 1, "last": None}]}))
            (res / "events.jsonl").write_text(json.dumps({"route": "DELETE /stores/:id", "ok": False, "outcome": "skip", "cycle": 1, "detail": "route absent on this build"}) + "\n"
                                              + json.dumps({"route": "CLI x0x status", "ok": False, "cycle": 1, "node": "a", "status": 1, "detail": "e"}) + "\n")
            (res / "preflight.json").write_text(json.dumps({"arm": arm}))
            (res / "inv.tsv").write_text("DELETE\t/stores/:id\tx\n")
            rows = [dict(s, key=k, allocator=allocator) for k in "abd" for s in samples(slope, restarted=k == "d")]
            (res / "samples.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
            run = subprocess.run([sys.executable, "-B", str(HERE / "summarize.py"), tmp, str(res / "inv.tsv"), str(res / "S.md"), *flags], capture_output=True, text=True)
            return run, (res / "S.md").read_text() if (res / "S.md").exists() else run.stderr

    def test_an_rss_failure_is_reported_but_fails_the_run_only_when_enforced(self):
        run, text = self.summarise(5.0)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("soak-a-studio1 FAIL", text)
        self.assertEqual(self.summarise(5.0, "--enforce-rss")[0].returncode, 3)
        self.assertEqual(self.summarise(0.0, "--enforce-rss")[0].returncode, 0)

    def test_a_void_control_arm_does_not_claim_the_expected_failure(self):
        _, text = self.summarise(5.0, arm="glibc", allocator="jemalloc")
        self.assertIn("**Void", text)
        self.assertNotIn("This is the control arm", text)
        self.assertIn("It fails the assertion, as it must.", self.summarise(5.0, arm="glibc", allocator="system")[1])

    def test_a_skipped_route_is_listed_with_its_reason_and_not_counted_as_covered(self):
        _, text = self.summarise(0.0)
        self.assertIn("route absent on this build", text)
        self.assertIn("1 failed, 0 soft failures, 1 skipped", text)
        self.assertIn("target/soak-jemalloc/release/x0x", text)
        self.assertIn("exercised at least once: **0**", text)


if __name__ == "__main__":
    unittest.main()
