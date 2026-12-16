#!/usr/bin/env python3
"""Offline unit tests for scripts/ci/nft-counters.py using saved sample JSON."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parent / "nft-counters.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("nft_counters", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


nft_counters = _load_module()

SAMPLE_NFT_COUNTERS_JSON = json.dumps(
    {
        "nftables": [
            {"metainfo": {"version": "1.0.9", "release_name": "Old Doc #3", "json_schema_version": 1}},
            {
                "counter": {
                    "family": "ip",
                    "name": "wan_tx",
                    "table": "filter",
                    "handle": 11,
                    "packets": 142,
                    "bytes": 18940,
                }
            },
            {
                "counter": {
                    "family": "ip",
                    "name": "wan_rx",
                    "table": "filter",
                    "handle": 12,
                    "packets": 139,
                    "bytes": 17520,
                }
            },
            {
                "counter": {
                    "family": "inet",
                    "name": "relay_drop",
                    "table": "nat_lab",
                    "handle": 3,
                    "packets": 0,
                    "bytes": 0,
                }
            },
        ]
    }
)

SAMPLE_NFT_RULESET_JSON = json.dumps(
    {
        "nftables": [
            {"metainfo": {"version": "1.0.9", "json_schema_version": 1}},
            {"table": {"family": "ip", "name": "filter", "handle": 1}},
            {
                "rule": {
                    "family": "ip",
                    "table": "filter",
                    "chain": "forward",
                    "handle": 7,
                    "comment": "nat_outbound",
                    "expr": [
                        {"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "lan0"}},
                        {"match": {"op": "==", "left": {"meta": {"key": "oifname"}}, "right": "wan0"}},
                        {"counter": {"packets": 88, "bytes": 12456}},
                        {"accept": None},
                    ],
                }
            },
            {
                "rule": {
                    "family": "ip",
                    "table": "filter",
                    "chain": "forward",
                    "handle": 9,
                    "expr": [
                        {"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "wan0"}},
                        {"counter": {"packets": 4, "bytes": 512}},
                        {"drop": None},
                    ],
                }
            },
        ]
    }
)

SAMPLE_IP_LINK_JSON = json.dumps(
    [
        {
            "ifindex": 1,
            "ifname": "lo",
            "flags": ["LOOPBACK", "UP", "LOWER_UP"],
            "stats64": {
                "rx": {"bytes": 4096, "packets": 40, "errors": 0, "dropped": 0},
                "tx": {"bytes": 4096, "packets": 40, "errors": 0, "dropped": 0},
            },
        },
        {
            "ifindex": 2,
            "ifname": "wan0",
            "flags": ["BROADCAST", "MULTICAST", "UP", "LOWER_UP"],
            "stats64": {
                "rx": {"bytes": 17520, "packets": 139, "errors": 0, "dropped": 1},
                "tx": {"bytes": 18940, "packets": 142, "errors": 0, "dropped": 0},
            },
        },
        {
            "ifindex": 3,
            "ifname": "lan0",
            "flags": ["BROADCAST", "MULTICAST", "UP", "LOWER_UP"],
            "stats": {
                "rx": {"bytes": 12456, "packets": 88, "errors": 0, "dropped": 0},
                "tx": {"bytes": 9800, "packets": 75, "errors": 0, "dropped": 0},
            },
        },
    ]
)


class NftCountersTests(unittest.TestCase):
    def test_parse_named_counters(self) -> None:
        parsed = nft_counters.parse_nft_counters(SAMPLE_NFT_COUNTERS_JSON)
        self.assertEqual(len(parsed), 3)
        self.assertEqual(
            parsed[0],
            {
                "kind": "named",
                "family": "ip",
                "table": "filter",
                "name": "wan_tx",
                "packets": 142,
                "bytes": 18940,
                "handle": 11,
            },
        )
        self.assertEqual(parsed[2]["name"], "relay_drop")
        self.assertEqual(parsed[2]["bytes"], 0)
        self.assertEqual(parsed[2]["packets"], 0)

    def test_parse_ruleset_inline_counters(self) -> None:
        parsed = nft_counters.parse_nft_counters(SAMPLE_NFT_RULESET_JSON)
        self.assertEqual(len(parsed), 2)
        self.assertEqual(
            parsed[0],
            {
                "kind": "rule",
                "family": "ip",
                "table": "filter",
                "chain": "forward",
                "name": "nat_outbound",
                "packets": 88,
                "bytes": 12456,
                "handle": 7,
                "iifname": "lan0",
                "oifname": "wan0",
            },
        )
        self.assertEqual(parsed[1]["name"], "handle:9")
        self.assertEqual(parsed[1]["iifname"], "wan0")
        self.assertNotIn("oifname", parsed[1])

    def test_parse_ip_link_stats_with_and_without_filter(self) -> None:
        all_ifaces = nft_counters.parse_ip_link_stats(SAMPLE_IP_LINK_JSON)
        self.assertEqual(set(all_ifaces.keys()), {"lo", "wan0", "lan0"})
        self.assertEqual(all_ifaces["wan0"]["rx_bytes"], 17520)
        self.assertEqual(all_ifaces["wan0"]["tx_bytes"], 18940)
        self.assertEqual(all_ifaces["wan0"]["total_bytes"], 36460)
        self.assertEqual(all_ifaces["wan0"]["total_packets"], 281)
        self.assertEqual(all_ifaces["wan0"]["rx_dropped"], 1)
        # 32-bit stats fallback
        self.assertEqual(all_ifaces["lan0"]["total_bytes"], 22256)

        wan_only = nft_counters.parse_ip_link_stats(SAMPLE_IP_LINK_JSON, interfaces={"wan0"})
        self.assertEqual(list(wan_only.keys()), ["wan0"])

    def test_read_snapshot_command_construction(self) -> None:
        calls: list[list[str]] = []

        def fake_runner(cmd: list[str]) -> str:
            calls.append(cmd)
            if "nft" in cmd:
                return SAMPLE_NFT_COUNTERS_JSON
            return SAMPLE_IP_LINK_JSON

        snap = nft_counters.read_snapshot(
            netns="x0x-r1",
            include_links=True,
            interfaces=["wan0"],
            use_sudo=True,
            runner=fake_runner,
        )
        self.assertEqual(
            calls,
            [
                ["sudo", "ip", "netns", "exec", "x0x-r1", "nft", "-j", "list", "counters"],
                ["sudo", "ip", "netns", "exec", "x0x-r1", "ip", "-s", "-j", "link"],
            ],
        )
        self.assertEqual(snap["netns"], "x0x-r1")
        self.assertEqual(
            snap["counters_by_name"]["ip/filter/wan_tx"],
            {"packets": 142, "bytes": 18940},
        )
        self.assertEqual(list(snap["interfaces"].keys()), ["wan0"])

    def test_read_snapshot_without_netns_or_links(self) -> None:
        calls: list[list[str]] = []

        def fake_runner(cmd: list[str]) -> str:
            calls.append(cmd)
            return SAMPLE_NFT_RULESET_JSON

        snap = nft_counters.read_snapshot(include_ruleset=True, runner=fake_runner)
        self.assertEqual(calls, [["nft", "-j", "list", "ruleset"]])
        self.assertIsNone(snap["netns"])
        self.assertNotIn("interfaces", snap)
        self.assertEqual(
            snap["counters_by_name"]["ip/filter/forward/nat_outbound"],
            {"packets": 88, "bytes": 12456},
        )

    def test_cli_reads_saved_sample_json_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            nft_path = tmp / "nft.json"
            link_path = tmp / "link.json"
            nft_path.write_text(SAMPLE_NFT_COUNTERS_JSON, encoding="utf-8")
            link_path.write_text(SAMPLE_IP_LINK_JSON, encoding="utf-8")

            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                rc = nft_counters.main(
                    [
                        "--netns",
                        "lab-wan",
                        "--nft-json",
                        str(nft_path),
                        "--link-json",
                        str(link_path),
                        "--interface",
                        "wan0",
                        "--pretty",
                    ]
                )

            self.assertEqual(rc, 0)
            payload = json.loads(stdout.getvalue())
            self.assertEqual(payload["netns"], "lab-wan")
            self.assertEqual(payload["counters_by_name"]["ip/filter/wan_rx"]["bytes"], 17520)
            self.assertEqual(list(payload["interfaces"].keys()), ["wan0"])
            self.assertEqual(payload["interfaces"]["wan0"]["tx_packets"], 142)

    def test_invalid_inputs_raise_value_error(self) -> None:
        with self.assertRaises(ValueError):
            nft_counters.parse_nft_counters("not json")
        with self.assertRaises(ValueError):
            nft_counters.parse_nft_counters("{}")
        with self.assertRaises(ValueError):
            nft_counters.parse_ip_link_stats("{}")


if __name__ == "__main__":
    unittest.main()
