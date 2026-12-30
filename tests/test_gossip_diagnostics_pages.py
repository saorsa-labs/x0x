#!/usr/bin/env python3
"""Tests for the tools and gates that read the paged GET /diagnostics/gossip.

No daemon and no socket: `FakeDaemon` pages its collections as x0xd does.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import sys
import tempfile
import types
import unittest
from pathlib import Path
from typing import Any
from unittest import mock
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parent.parent
for directory in ("scripts", "tests", "tests/soak/full_api"):
    sys.path.insert(0, str(ROOT / directory))

import bandwidth_baseline_analyze as analyzer  # noqa: E402
import gossip_diagnostics_pages as pages  # noqa: E402
import helpers as soak_helpers  # noqa: E402
import launch_readiness  # noqa: E402

DEFAULT_LIMIT = 20
MAX_LIMIT = 500
COLLECTIONS = (
    "subscribed_topics",
    "outbound_by_topic_named",
    "inbound_by_topic",
    "egress_budget.leaf_egress.by_topic_and_purpose",
    "pubsub_stages.outbound_by_topic",
    "pubsub_stages.ingress_by_topic",
    "pubsub_stages.suppressed_peers",
    "pubsub_stages.peer_scores",
    "pubsub_stages.peer_scores_by_topic",
)


def load_script(name: str, path: str) -> types.ModuleType:
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def busy_body(topics: int = 0, suppressed: int = 0, scores: int = 0) -> dict[str, Any]:
    by_topic: dict[str, dict[str, Any]] = {}
    for i in range(scores):
        by_topic.setdefault(f"t{i % 7}", {})[f"p{i}"] = {"score": 0.5}
    leaf = {
        "by_topic_and_purpose": [
            {"topic": [i], "purpose": "EAGER", "sent_bytes": i} for i in range(topics)
        ]
    }
    return {
        "ok": True,
        "uptime_secs": 100,
        "participation": {"relay_bytes": 0},
        "subscribed_topics": [{"topic_id_hex8": f"{i:x}", "name": f"n{i}"} for i in range(topics)],
        "outbound_by_topic_named": [
            {"topic_id_hex8": f"{i:x}", "name": f"n{i}"} for i in range(topics)
        ],
        "inbound_by_topic": {"caps": {"eager": {"frames": 1, "bytes": 1}}},
        "egress_budget": {"leaf_egress": leaf},
        "leaf_egress": {"leaf_egress_snapshot": copy.deepcopy(leaf)},
        "pubsub_stages": {
            "outbound_by_topic": {
                f"{i:x}": {"eager": {"msgs": 1, "bytes": 1000 + i}} for i in range(topics)
            },
            "ingress_by_topic": {f"{i:x}": {"accepted_unique": i} for i in range(topics)},
            "suppressed_peers": [
                {"topic": f"t{i % 3}", "peer_id": f"p{i}"} for i in range(suppressed)
            ],
            "peer_scores": [
                {"topic": f"t{i % 7}", "peer_id": f"p{i}", "role": "lazy", "eager_eligible": True}
                for i in range(scores)
            ],
            "peer_scores_by_topic": by_topic,
        },
    }


class FakeDaemon:
    def __init__(self, body: dict[str, Any], *, paged: bool = True) -> None:
        self.body = body
        self.paged = paged
        self.requests: list[str] = []

    def get(self, path: str) -> dict[str, Any]:
        self.requests.append(path)
        body = copy.deepcopy(self.body)
        if not self.paged:
            return body
        query = parse_qs(urlsplit(path).query)
        limit = min(int(query.get("limit", [DEFAULT_LIMIT])[0]), MAX_LIMIT)
        offset = int(query.get("offset", [0])[0])
        collections = {}
        for name in COLLECTIONS:
            *parents, last = name.split(".")
            parent = body
            for key in parents:
                parent = parent[key]
            rows = parent[last]
            if name in pages.PAIR_COLLECTIONS:
                pairs = sorted((t, p) for t, peers in rows.items() for p in peers)
                window = pairs[offset : offset + limit]
                cut: Any = {}
                for topic, peer in window:
                    cut.setdefault(topic, {})[peer] = rows[topic][peer]
                total, returned = len(pairs), len(window)
            else:
                total = len(rows)
                if isinstance(rows, dict):
                    cut = dict(list(rows.items())[offset : offset + limit])
                else:
                    cut = rows[offset : offset + limit]
                returned = len(cut)
            parent[last] = cut
            collections[name] = {"total": total, "returned": returned}
        body["leaf_egress"]["leaf_egress_snapshot"] = copy.deepcopy(
            body["egress_budget"]["leaf_egress"]
        )
        body["pubsub_stages_paging"] = {
            "offset": offset,
            "limit": limit,
            "total": max(c["total"] for c in collections.values()),
            "truncated": any(c["returned"] < c["total"] for c in collections.values()),
            "collections": collections,
        }
        return body


class WalkTests(unittest.TestCase):
    def test_all_pages_join_into_the_full_body(self) -> None:
        full = busy_body(topics=1024, suppressed=40, scores=1300)
        daemon = FakeDaemon(full)
        joined = pages.fetch_all(daemon.get, require=COLLECTIONS)
        paging = joined.pop("pubsub_stages_paging")
        self.assertEqual(full, joined)
        self.assertFalse(paging["truncated"])
        self.assertEqual(3, len(daemon.requests))

    def test_a_daemon_that_does_not_page_is_read_once(self) -> None:
        full = busy_body(topics=700)
        daemon = FakeDaemon(full, paged=False)
        self.assertEqual(full, pages.fetch_all(daemon.get, require=COLLECTIONS))
        self.assertEqual(1, len(daemon.requests))

    def test_a_row_that_moves_past_the_walk_is_fetched_again(self) -> None:
        name = "pubsub_stages.outbound_by_topic"
        daemon = FakeDaemon(busy_body(topics=600))

        def moving(bad_walks: int):
            def fetch(path: str) -> dict[str, Any]:
                body = daemon.get(path)
                walk = sum("offset" in request for request in daemon.requests)
                if "offset" in path and walk <= bad_walks:
                    body["pubsub_stages"]["outbound_by_topic"].popitem()
                return body

            return fetch

        body = pages.fetch_all(moving(1), require=(name,))
        self.assertEqual(600, len(body["pubsub_stages"]["outbound_by_topic"]))
        daemon.requests.clear()
        with self.assertRaisesRegex(RuntimeError, name):
            pages.fetch_all(moving(99), require=(name,))


class GateTests(unittest.TestCase):
    def test_suppressed_peers_gate_still_fails_above_200(self) -> None:
        daemon = FakeDaemon(busy_body(suppressed=201, scores=1300))
        one_page = launch_readiness.extract_counters(daemon.get(pages.PATH))
        self.assertEqual(201, one_page["suppressed_peers_size"])
        self.assertEqual(1300, one_page["peer_scores_total"])

        with mock.patch.object(
            launch_readiness,
            "fetch_remote_json",
            side_effect=lambda _node, _ip, _token, path, _timeout: daemon.get(path),
        ):
            diag = launch_readiness.fetch_diagnostics("nyc", "192.0.2.1", "token")
        post = launch_readiness.extract_counters(diag)
        self.assertEqual(1300, post["peer_scores_lazy"])
        self.assertAlmostEqual(201 / 1300, launch_readiness.suppressed_peers_ratio(post))
        deltas = {
            "nyc": {
                "dispatcher_completed": 1000,
                "dispatcher_timed_out": 0,
                "recv_pump_dropped_full": 0,
                "per_peer_timeout_count": 0,
                "data_tx_high_water_count": 0,
            }
        }
        scenario = launch_readiness.ScenarioResult(name="baseline", duration_secs=1.0)
        passed, violations = launch_readiness.evaluate_slos(
            "limited-production", deltas, {"nyc": post}, scenario
        )
        self.assertFalse(passed)
        self.assertTrue(any("suppressed_peers steady 201" in v for v in violations), violations)

    def test_soak_topic_counts_are_totals(self) -> None:
        daemon = FakeDaemon(busy_body(topics=75))
        self.assertEqual((75, 75), soak_helpers.topic_counts(daemon.get(pages.PATH)))
        self.assertEqual((None, None), soak_helpers.topic_counts({}))

    def test_analyzer_refuses_a_single_page(self) -> None:
        before, after = busy_body(topics=75), busy_body(topics=75)
        after["uptime_secs"] = 700
        with self.assertRaisesRegex(ValueError, "only one page"):
            analyzer.analyze_window(
                FakeDaemon(before).get(pages.PATH), FakeDaemon(after).get(pages.PATH)
            )
        analyzer.analyze_window(
            pages.fetch_all(FakeDaemon(before).get), pages.fetch_all(FakeDaemon(after).get)
        )

    def test_resilience_receipts_find_a_topic_off_the_first_page(self) -> None:
        soak = load_script("resilience_netns_soak_pages", "scripts/ci/resilience-netns-soak.py")
        daemon = FakeDaemon(busy_body(topics=600))
        node = types.SimpleNamespace(
            name="n1",
            offline=False,
            proc=types.SimpleNamespace(poll=lambda: None),
            api_req_raw=lambda _method, path, timeout: (200, daemon.get(path)),
        )
        down = types.SimpleNamespace(
            name="n2",
            offline=False,
            proc=types.SimpleNamespace(poll=lambda: None),
            api_req_raw=lambda _method, _path, timeout: (0, {"ok": False}),
        )
        runner = next(
            value
            for value in vars(soak).values()
            if isinstance(value, type) and hasattr(value, "_snapshot_gossip_receipts")
        )
        found = runner._snapshot_gossip_receipts(None, [down, node], "n599", None)
        self.assertEqual((f"{599:x}", {"n1": 599}), found)


class CaptureEgressTests(unittest.TestCase):
    def test_capture_reads_every_topic_over_http(self) -> None:
        with mock.patch.dict(sys.modules, {"blake3": types.SimpleNamespace(blake3=None)}):
            capture = load_script("capture_egress", "scripts/capture-egress.py")
        daemon = FakeDaemon(busy_body(topics=600))
        seen: list[tuple[str, str]] = []

        class Opener:
            def open(self, request: Any, timeout: float) -> Any:
                seen.append((request.full_url, request.get_header("Authorization")))
                parts = urlsplit(request.full_url)
                raw = json.dumps(daemon.get(f"{parts.path}?{parts.query}")).encode()
                response = mock.MagicMock()
                response.__enter__.return_value.read.return_value = raw
                return response

        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp)
            (data_dir / "api.port").write_text("127.0.0.1:12700\n", encoding="utf-8")
            (data_dir / "api-token").write_text("file-token\n", encoding="utf-8")
            with (
                mock.patch.object(capture.urllib.request, "build_opener", return_value=Opener()),
                mock.patch.dict(capture.os.environ, {"X0X_API_TOKEN": ""}),
            ):
                gossip = capture.fetch_gossip(data_dir)
        self.assertEqual(600, len(gossip["pubsub_stages"]["outbound_by_topic"]))
        self.assertEqual(
            [
                ("http://127.0.0.1:12700/diagnostics/gossip?limit=500", "Bearer file-token"),
                (
                    "http://127.0.0.1:12700/diagnostics/gossip?limit=500&offset=500",
                    "Bearer file-token",
                ),
            ],
            seen,
        )


if __name__ == "__main__":
    unittest.main()
