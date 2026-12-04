#!/usr/bin/env python3
"""Offline unit tests for scripts/ci/nat-matrix-x0x.py (runs on any OS)."""

from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parent / "nat-matrix-x0x.py"
SPEC = importlib.util.spec_from_file_location("nat_matrix_x0x", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class TestNatMatrixX0x(unittest.TestCase):
    def test_render_config_preserves_phase3_defaults_when_unset(self) -> None:
        cfg = MOD.render_x0xd_config(
            data_dir=Path("/tmp/node-a"),
            identity_dir=Path("/tmp/node-a/id"),
            bind_address="[::]:5483",
            network_id="test-net",
            bootstrap_peers=["198.52.3.10:5483"],
            relay_service_enabled=None,
        )
        self.assertIn('identity_dir = "/tmp/node-a/id"', cfg)
        self.assertIn('mdns_enabled = false', cfg)
        self.assertNotIn("relay_service_enabled", cfg)
        self.assertNotIn("relay_forward_mode", cfg)
        self.assertNotIn("auto_migrate", cfg)
        self.assertNotIn("standby_relay_failover", cfg)
        self.assertNotIn("keep_alive_policy", cfg)

    def test_render_config_supports_explicit_relay_override(self) -> None:
        cfg_on = MOD.render_x0xd_config(
            data_dir=Path("/tmp/rel"),
            identity_dir=Path("/tmp/rel/id"),
            bind_address="[::]:5483",
            network_id="test-net",
            bootstrap_peers=[],
            relay_service_enabled=True,
        )
        self.assertIn("relay_service_enabled = true", cfg_on)
        cfg_off = MOD.render_x0xd_config(
            data_dir=Path("/tmp/coord"),
            identity_dir=Path("/tmp/coord/id"),
            bind_address="0.0.0.0:5483",
            network_id="test-net",
            bootstrap_peers=[],
            relay_service_enabled=False,
        )
        self.assertIn("relay_service_enabled = false", cfg_off)

    def test_parse_nft_counter(self) -> None:
        sample = 'ip saddr 198.52.4.10 counter packets 12 bytes 14400 accept comment "direct_allow_ab"\n'
        self.assertEqual(MOD.parse_nft_counter(sample, "direct_allow"), (12, 14400))

    def test_all_four_scenarios_registered(self) -> None:
        self.assertEqual(list(MOD.SCENARIOS.keys()), ["x1", "x2", "x3", "x4"])

    def test_assert_dm_raw_quic_rejects_gossip_inbox_fallback(self) -> None:
        MOD.assert_dm_raw_quic({"ok": True, "path": "raw_quic_acked"}, "ok-case")
        with self.assertRaises(MOD.AssertionFailure):
            MOD.assert_dm_raw_quic({"ok": True, "path": "gossip_inbox"}, "gossip-fallback")
        with self.assertRaises(MOD.AssertionFailure):
            MOD.assert_dm_raw_quic({"ok": False, "path": "raw_quic_acked"}, "not-ok")

    def test_assert_peer_mtu_healthy_rejects_missing_or_blackholed_rows(self) -> None:
        good = {
            "per_peer_transport": [
                {"peer_id": "abc", "connected": True, "current_mtu": 1230, "black_holes_detected": 0}
            ]
        }
        row = MOD.assert_peer_mtu_healthy(good, "abc", max_mtu=1280, label="good")
        self.assertEqual(row["current_mtu"], 1230)
        with self.assertRaises(MOD.AssertionFailure):
            MOD.assert_peer_mtu_healthy({"per_peer_transport": []}, "abc", max_mtu=1280, label="missing")
        with self.assertRaises(MOD.AssertionFailure):
            MOD.assert_peer_mtu_healthy(
                {"per_peer_transport": [{"peer_id": "abc", "connected": True, "current_mtu": None, "black_holes_detected": 0}]},
                "abc",
                max_mtu=1280,
                label="none-mtu",
            )
        with self.assertRaises(MOD.AssertionFailure):
            MOD.assert_peer_mtu_healthy(
                {"per_peer_transport": [{"peer_id": "abc", "connected": True, "current_mtu": 1230, "black_holes_detected": 1}]},
                "abc",
                max_mtu=1280,
                label="blackhole",
            )

    def test_assert_generation_preserved_rejects_none_and_mismatch(self) -> None:
        MOD.assert_generation_preserved(2, 2, "same")
        with self.assertRaises(MOD.AssertionFailure):
            MOD.assert_generation_preserved(None, None, "both-none")
        with self.assertRaises(MOD.AssertionFailure):
            MOD.assert_generation_preserved(2, 3, "changed")

    def test_wait_until_retries_transient_infra_errors(self) -> None:
        calls = {"n": 0}

        def flaky() -> str | None:
            calls["n"] += 1
            if calls["n"] < 2:
                raise MOD.InfraError("transient curl timeout")
            return "recovered"

        self.assertEqual(MOD.wait_until(flaky, 2.0, interval_s=0.01, desc="flaky"), "recovered")
        self.assertEqual(calls["n"], 2)


if __name__ == "__main__":
    unittest.main()
