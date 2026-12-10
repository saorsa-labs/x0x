#!/usr/bin/env python3
"""Offline unit tests for scripts/ci/nat-matrix-x0x.py (runs on any OS)."""

from __future__ import annotations

import importlib.util
import tempfile
import unittest
from datetime import datetime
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

    def test_peer_transport_generation_ignores_disconnected_rows(self) -> None:
        diag = {
            "per_peer_transport": [
                {"peer_id": "m1", "connected": False, "generation": 1},
                {"peer_id": "m2", "connected": True, "generation": 4},
                {"peer_id": "m3", "connected": True, "generation": None},
            ]
        }
        self.assertIsNone(MOD.peer_transport_generation(diag, "m1"))
        self.assertEqual(MOD.peer_transport_generation(diag, "m2"), 4)
        self.assertIsNone(MOD.peer_transport_generation(diag, "m3"))
        self.assertIsNone(MOD.peer_transport_generation(diag, "missing"))

    def test_migration_successful_side_and_stage3_failover_order(self) -> None:
        self.assertIsNone(
            MOD.migration_successful_side(
                {"migration": {"successful": 0}},
                {"migration": {"successful": 0}},
            )
        )
        self.assertEqual(
            MOD.migration_successful_side(
                {"migration": {"successful": 1}},
                {"migration": {"successful": 0}},
            ),
            "a",
        )
        self.assertEqual(
            MOD.migration_successful_side(
                {"migration": {"successful": 0}},
                {"migration": {"successful": 2}},
            ),
            "b",
        )
        self.assertEqual(MOD.stage3_failover_order("a"), ("a", "b"))
        self.assertEqual(MOD.stage3_failover_order("b"), ("b", "a"))

    def _make_x3_sample(
        self,
        gen_a: int | None,
        gen_b: int | None,
        rel_sessions: int,
        probed_a: int = 0,
        probed_b: int = 0,
    ) -> tuple[dict, dict, dict]:
        diag_a = {
            "per_peer_transport": (
                [{"peer_id": "mb", "connected": True, "generation": gen_a}] if gen_a is not None else []
            ),
            "migration": {"paths_probed": probed_a, "successful": 0},
        }
        diag_b = {
            "per_peer_transport": (
                [{"peer_id": "ma", "connected": True, "generation": gen_b}] if gen_b is not None else []
            ),
            "migration": {"paths_probed": probed_b, "successful": 0},
        }
        rel_diag = {"relay": {"sessions": rel_sessions}}
        return diag_a, diag_b, rel_diag

    def test_x3_stage1_settled_does_not_return_early_with_two_sessions(self) -> None:
        clock = {"t": 0.0}
        timeline = [
            self._make_x3_sample(None, None, 0),
            self._make_x3_sample(1, 1, 1, probed_a=0, probed_b=0),
            self._make_x3_sample(1, 1, 2, probed_a=0, probed_b=0),
            self._make_x3_sample(1, 1, 2, probed_a=1, probed_b=0),
        ]
        idx = {"i": 0}
        fallback_calls = {"n": 0}

        def sample() -> tuple[dict, dict, dict]:
            i = min(idx["i"], len(timeline) - 1)
            idx["i"] += 1
            return timeline[i]

        def sleep_fn(dt: float) -> None:
            clock["t"] += dt

        gens = MOD.wait_x3_stage1_settled(
            sample,
            "ma",
            "mb",
            lambda: fallback_calls.__setitem__("n", fallback_calls["n"] + 1),
            connect_timeout_s=22.0,
            settle_timeout_s=20.0,
            single_session_grace_s=4.0,
            interval_s=0.5,
            now_fn=lambda: clock["t"],
            sleep_fn=sleep_fn,
        )
        self.assertEqual(gens, (1, 1))
        self.assertEqual(fallback_calls["n"], 0)
        self.assertGreaterEqual(clock["t"], 5.0)

    def test_x3_stage1_settled_resets_probe_baseline_on_tiebreaker_rollover(self) -> None:
        clock = {"t": 0.0}
        timeline = [
            self._make_x3_sample(1, 1, 1, probed_a=0, probed_b=0),
            self._make_x3_sample(1, 1, 1, probed_a=1, probed_b=0),
            self._make_x3_sample(2, 2, 2, probed_a=1, probed_b=0),
            self._make_x3_sample(2, 2, 2, probed_a=1, probed_b=0),
            self._make_x3_sample(2, 2, 2, probed_a=1, probed_b=1),
        ]
        idx = {"i": 0}
        fallback_calls = {"n": 0}

        def sample() -> tuple[dict, dict, dict]:
            i = min(idx["i"], len(timeline) - 1)
            idx["i"] += 1
            return timeline[i]

        gens = MOD.wait_x3_stage1_settled(
            sample,
            "ma",
            "mb",
            lambda: fallback_calls.__setitem__("n", fallback_calls["n"] + 1),
            connect_timeout_s=22.0,
            settle_timeout_s=20.0,
            single_session_grace_s=4.0,
            interval_s=0.5,
            now_fn=lambda: clock["t"],
            sleep_fn=lambda dt: clock.__setitem__("t", clock["t"] + dt),
        )
        self.assertEqual(gens, (2, 2))
        self.assertEqual(fallback_calls["n"], 0)
        self.assertGreaterEqual(clock["t"], 5.5)

    def test_x3_stale_handshake_hold_waits_until_last_trigger_plus_32s(self) -> None:
        self.assertEqual(MOD.X3_STALE_HANDSHAKE_HOLD_S, 32.0)
        clock = {"t": 22.0}
        waited = MOD.wait_x3_stale_handshakes_expired(
            10.0,
            interval_s=0.5,
            now_fn=lambda: clock["t"],
            sleep_fn=lambda dt: clock.__setitem__("t", clock["t"] + dt),
        )
        self.assertAlmostEqual(clock["t"], 42.0, places=6)
        self.assertAlmostEqual(waited, 20.0, places=6)

        waited_again = MOD.wait_x3_stale_handshakes_expired(
            10.0,
            interval_s=0.5,
            now_fn=lambda: clock["t"],
            sleep_fn=lambda dt: clock.__setitem__("t", clock["t"] + dt),
        )
        self.assertEqual(waited_again, 0.0)
        self.assertAlmostEqual(clock["t"], 42.0, places=6)

    def test_x3_stale_handshake_hold_extends_on_late_trigger(self) -> None:
        clock = {"t": 20.0}
        trigger = {"t": 10.0}

        def sleep_fn(dt: float) -> None:
            clock["t"] += dt
            if clock["t"] >= 25.0 and trigger["t"] < 25.0:
                trigger["t"] = 25.0

        waited = MOD.wait_x3_stale_handshakes_expired(
            lambda: trigger["t"],
            interval_s=0.5,
            now_fn=lambda: clock["t"],
            sleep_fn=sleep_fn,
        )
        self.assertAlmostEqual(clock["t"], 57.0, places=6)
        self.assertAlmostEqual(waited, 37.0, places=6)

    def test_x3_stale_handshake_hold_uses_peer_log_wallclock_and_falls_back(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_a = Path(tmp) / "x3_peer_a.log"
            log_b = Path(tmp) / "x3_peer_b.log"
            log_a.write_text(
                "2026-12-10T18:55:22.466760Z  INFO ant_quic::nat_traversal_api: "
                "Establishing connection to validated candidate 198.52.5.10:5483 for peer PeerId([1])\n",
                encoding="utf-8",
            )
            log_b.write_text(
                "\x1b[2m2026-12-10T18:55:23.500000Z\x1b[0m  INFO ant_quic::nat_traversal_api: "
                "Establishing connection to validated candidate 198.52.4.10:5483 for peer PeerId([2])\n",
                encoding="utf-8",
            )
            ts_b = datetime.fromisoformat("2026-12-10T18:55:23.500000+00:00").timestamp()
            self.assertAlmostEqual(
                MOD.parse_last_direct_handshake_wallclock([log_a, log_b]),
                ts_b,
                places=6,
            )

            mono = {"t": 15.0}
            wall = {"t": ts_b + 14.0}
            appended = {"done": False}

            def sleep_fn(dt: float) -> None:
                mono["t"] += dt
                wall["t"] += dt
                if not appended["done"] and wall["t"] >= ts_b + 20.0:
                    appended["done"] = True
                    with open(log_a, "a", encoding="utf-8") as fp:
                        fp.write(
                            "2026-12-10T18:55:28.500000Z  INFO ant_quic::nat_traversal_api: "
                            "Establishing connection to validated candidate 198.52.5.10:5483 for peer PeerId([1])\n"
                        )

            MOD.wait_x3_stale_handshakes_expired(
                0.0,
                log_paths=[log_a, log_b],
                interval_s=0.5,
                now_fn=lambda: mono["t"],
                wall_now_fn=lambda: wall["t"],
                sleep_fn=sleep_fn,
            )
            ts_late = datetime.fromisoformat("2026-12-10T18:55:28.500000+00:00").timestamp()
            self.assertAlmostEqual(wall["t"], ts_late + 32.0, places=6)

            bad_log = Path(tmp) / "unparseable.log"
            bad_log.write_text("not-a-timestamp Establishing connection to validated candidate\n", encoding="utf-8")
            self.assertIsNone(MOD.parse_last_direct_handshake_wallclock([bad_log, Path(tmp) / "missing.log"]))
            fb_clock = {"t": 15.0}
            MOD.wait_x3_stale_handshakes_expired(
                10.0,
                log_paths=[bad_log, Path(tmp) / "missing.log"],
                interval_s=0.5,
                now_fn=lambda: fb_clock["t"],
                wall_now_fn=lambda: ts_b + 100.0,
                sleep_fn=lambda dt: fb_clock.__setitem__("t", fb_clock["t"] + dt),
            )
            self.assertAlmostEqual(fb_clock["t"], 42.0, places=6)

    def test_x3_stage1_settled_waits_single_session_grace_when_one_side_dials(self) -> None:
        clock = {"t": 0.0}
        fallback_calls = {"n": 0}

        def sample() -> tuple[dict, dict, dict]:
            return self._make_x3_sample(1, 1, 1, probed_a=1, probed_b=0)

        gens = MOD.wait_x3_stage1_settled(
            sample,
            "ma",
            "mb",
            lambda: fallback_calls.__setitem__("n", fallback_calls["n"] + 1),
            connect_timeout_s=22.0,
            settle_timeout_s=20.0,
            single_session_grace_s=4.0,
            interval_s=0.5,
            now_fn=lambda: clock["t"],
            sleep_fn=lambda dt: clock.__setitem__("t", clock["t"] + dt),
        )
        self.assertEqual(gens, (1, 1))
        self.assertEqual(fallback_calls["n"], 0)
        self.assertGreaterEqual(clock["t"], 4.0)

    def test_x3_stage1_settled_falls_back_after_autoconnect_timeout(self) -> None:
        clock = {"t": 0.0}
        state = {"connected": False, "polls_after_connect": 0}
        fallback_calls = {"n": 0}

        def fallback() -> None:
            fallback_calls["n"] += 1
            state["connected"] = True

        def sample() -> tuple[dict, dict, dict]:
            if not state["connected"]:
                return self._make_x3_sample(None, None, 0)
            state["polls_after_connect"] += 1
            probed = 1 if state["polls_after_connect"] >= 2 else 0
            return self._make_x3_sample(1, 1, 1, probed_a=probed, probed_b=0)

        gens = MOD.wait_x3_stage1_settled(
            sample,
            "ma",
            "mb",
            fallback,
            connect_timeout_s=2.0,
            fallback_wait_s=5.0,
            settle_timeout_s=10.0,
            single_session_grace_s=1.0,
            interval_s=0.5,
            now_fn=lambda: clock["t"],
            sleep_fn=lambda dt: clock.__setitem__("t", clock["t"] + dt),
        )
        self.assertEqual(gens, (1, 1))
        self.assertEqual(fallback_calls["n"], 1)

    def test_x3_stage1_settled_fails_when_no_migration_probe_starts(self) -> None:
        clock = {"t": 0.0}

        with self.assertRaises(MOD.AssertionFailure):
            MOD.wait_x3_stage1_settled(
                lambda: self._make_x3_sample(1, 1, 2, probed_a=0, probed_b=0),
                "ma",
                "mb",
                lambda: None,
                connect_timeout_s=2.0,
                settle_timeout_s=3.0,
                single_session_grace_s=1.0,
                interval_s=0.5,
                now_fn=lambda: clock["t"],
                sleep_fn=lambda dt: clock.__setitem__("t", clock["t"] + dt),
            )

    def test_wait_external_addr_and_gossip_discover_require_wan_addr(self) -> None:
        class FakeNode:
            def __init__(self, name: str, agent_id: str) -> None:
                self.name = name
                self.agent_id = agent_id
                self.announces = 0
                self.diag_calls = 0
                self.disc_calls = 0

            def announce(self) -> None:
                self.announces += 1

            def diag(self) -> dict:
                self.diag_calls += 1
                if self.diag_calls < 2:
                    return {"external_addrs": []}
                return {"external_addrs": ["198.52.4.10:5483"]}

            def api_get(self, path: str) -> dict:
                self.disc_calls += 1
                if path != "/agents/discovered":
                    raise AssertionError(path)
                if self.disc_calls == 1:
                    return {"agents": [{"agent_id": "target-id", "addresses": []}]}
                return {"agents": [{"agent_id": "target-id", "addresses": ["198.52.5.10:5483"]}]}

        src = FakeNode("peer_a", "src-id")
        target = FakeNode("peer_b", "target-id")
        self.assertEqual(MOD._wait_external_addr(src, "198.52.4.10", timeout_s=2.0), "198.52.4.10:5483")
        self.assertEqual(src.diag_calls, 2)
        MOD._wait_gossip_discover(src, target, timeout_s=5.0, required_addr_prefix="198.52.5.10:")
        self.assertEqual(src.disc_calls, 2)


if __name__ == "__main__":
    unittest.main()
