#!/usr/bin/env python3
"""Constructor-free synthetic controls over the actual #501 derivation module."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import tomllib
import unittest

spec = importlib.util.spec_from_file_location("derive501", Path(__file__).with_name("derive-legacy-bus-attempts.py"))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
LOCK = ('[[package]]\nname="saorsa-gossip-pubsub"\nversion="' + module.REGISTRY_PUBSUB_VERSION
        + '"\nsource="' + module.REGISTRY_PUBSUB_SOURCE + '"\nchecksum="' + module.REGISTRY_PUBSUB_SHA + '"\n').encode()
GIT_LOCK = ('[[package]]\nname="saorsa-gossip-pubsub"\nversion="' + module.GIT_PUBSUB_VERSION
            + '"\nsource="' + module.GIT_PUBSUB_SOURCE_CURRENT + '"\n').encode()
GIT_LOCK_ACCOUNTING = GIT_LOCK.replace(module.GIT_PUBSUB_REV_CURRENT.encode(),
                                       module.GIT_PUBSUB_REV_ACCOUNTING.encode())


def fixture():
    def sample(at, eager, subscribed):
        counters = {k: {"msgs": int(eager > 0) if k == "eager" else 0, "bytes": eager if k == "eager" else 0} for k in module.KINDS}
        control_row = {"topic_id_hex8": module.CONTROL,
                       "outbound": {k: {"msgs": 0, "bytes": 0} for k in module.KINDS}}
        return {"begin_ns": at, "end_ns": at + 1,
                "egress": {"subscribed_topics": [{"topic_id_hex8": module.BUS}] if subscribed else [],
                           "outbound_by_topic_named": ([{"topic_id_hex8": module.BUS, "outbound": counters}] if subscribed else []) + [control_row],
                           "egress_budget": {"byte_policy": "observe_only", "repair": {"tracking_overflow": 0}}},
                "participation": {"mode": "leaf", "relay_bytes": 0},
                "stages": {"peer_scores": [{"topic": module.BUS, "role": "eager", "eager_eligible": True, "peer_id": "44" * 8}]}}
    record = {"schema": 2, "selector": module.SELECTOR, "phase": "complete", "outcome": "PASS", "pid": 10,
            "identities": [{"agent": b * 32, "machine": b * 32} for b in ("11", "22", "33", "44")],
            "generator_peer_hex8": "11" * 8, "binary_sha256": "ab" * 32,
            "build_lock_sha256": hashlib.sha256(LOCK).hexdigest(),
            "universe": [{"name": "synthetic-bus", "full_id_hex": module.BUS + "0" * 48, "topic_id_hex8": module.BUS},
                         {"name": module.KEY_CACHE_CONTROL_TOPIC, "full_id_hex": module.CONTROL + "0" * 48, "topic_id_hex8": module.CONTROL}],
            "samples": {"D5": {"t0": sample(2_000_000_000, 0, True), "t1": sample(12_000_000_000, 100, True)},
                        "O5": {"t0": sample(2_000_000_000, 0, False), "t1": sample(12_000_000_000, 0, False)}},
            "load": {"sent": 200, "payload_bytes": 4096, "period_ms": 50, "elapsed_ns": 10000000000, "fanouts": [3] * 200, "witness_observed_during_load": 170}}

    ids = {label: record["identities"][i]["machine"] for i, label in enumerate(module.LABELS)}
    def check(at):
        return {"begin_ns": at, "end_ns": at + 2, "set_at_ns": 100,
                "check_ns": at + 1, "age_ns": at + 1 - 100, "live": True, "verdict": "Suppressed"}
    record["topology"] = {"expected_allowed": copy.deepcopy(module.EXPECTED),
        "forbidden_pairs": [["G5", "W5"], ["D5", "O5"]], "peer_ids": ids,
        "intervening_allowed_edge_state": "unknown",
        "configuration": "two reverse test Admin installations and two public forward disconnects; gossip admission only",
        "observations": {phase: {label: {"begin_ns": at, "end_ns": at + 1,
                            "admitted": [ids[v] for v in module.EXPECTED[label]]}
                         for label in module.LABELS}
                         for phase, at in (("pre_cut", 1_000_000_000), ("t1", 13_000_000_000))},
        "suppression": {edge: {"initial_set_at_ns": 100, "pre_check": check(1_000_000_000),
                               "final_check": check(13_000_000_000), "set_at_stable": True,
                               "ttl_ns": module.TTL_NS, "margin_ns": module.MARGIN_NS}
                        for edge in module.EDGES}}
    record["topology"]["operations"] = {}
    for owner, peer in (("G5", "W5"), ("D5", "O5")):
        record["topology"]["operations"][owner + "|" + peer] = {
            kind: {"owner": source, "peer": target, "owner_peer_id": ids[source], "peer_id": ids[target],
                   "begin_ns": begin, "end_ns": end, "set_at_ns": 100, "result": result}
            for kind, source, target, begin, end, result in (
                ("reverse_install", peer, owner, 99, 100, "Installed"),
                ("forward_disconnect", owner, peer, 100, 101, "Ok"))}
    return record


def output(record):
    records = []
    for phase in ("setup", "t0", "t1", "validated", "complete"):
        r = copy.deepcopy(record)
        r["phase"] = phase
        r["outcome"] = "PASS" if phase == "complete" else "OBSERVED"
        records.append(module.PREFIX + json.dumps(r).encode())
    return b"\n".join(records) + b"\n"


class DerivationControls(unittest.TestCase):
    def test_actual_build_lock_has_reviewed_producer(self):
        workspace = Path(__file__).resolve().parents[2]
        lock = tomllib.loads((workspace / "Cargo.lock").read_text())
        producers = [p for p in lock["package"] if p["name"] == "saorsa-gossip-pubsub"]
        self.assertEqual(len(producers), 1)
        self.assertTrue(module.reviewed_producer(producers[0]))

    def test_workspace_and_rust_premises_match_independently(self):
        workspace = Path(__file__).resolve().parents[2]
        module.validate_source_premise(
            (workspace / "Cargo.toml").read_bytes(),
            (workspace / "src/legacy_bus_interop_tests.rs").read_bytes(),
        )

    def test_source_premise_drift_is_rejected(self):
        workspace = Path(__file__).resolve().parents[2]
        cargo = (workspace / "Cargo.toml").read_bytes()
        rust = (workspace / "src/legacy_bus_interop_tests.rs").read_bytes()
        registry_cargo = b'[dependencies]\nsaorsa-gossip-pubsub = "=0.7.16"\n'
        git_pin_cargo = b'[dependencies]\nsaorsa-gossip-pubsub = "=0.5.85"\n'

        def git_cargo(rev):
            return (git_pin_cargo + b'[patch.crates-io]\nsaorsa-gossip-pubsub = { git = "'
                    + module.GIT_PUBSUB_URL.encode() + b'", rev = "' + rev.encode() + b'" }\n')

        module.validate_source_premise(registry_cargo, rust)
        module.validate_source_premise(git_cargo(module.GIT_PUBSUB_REV_CURRENT), rust)
        module.validate_source_premise(git_cargo(module.GIT_PUBSUB_REV_ACCOUNTING), rust)
        for cargo_input, rust_input, code in (
            # The previous exact pin is rejected.
            (cargo.replace(b'saorsa-gossip-pubsub = "=0.7.16"',
                           b'saorsa-gossip-pubsub = "=0.7.15"'), rust, "WORKSPACE_PUBSUB_PIN_MISMATCH"),
            (git_cargo("0" * 40), rust, "WORKSPACE_PUBSUB_PATCH_MISMATCH"),
            (registry_cargo.replace(b'=0.7.16', b'0.7.16'), rust, "WORKSPACE_PUBSUB_PIN_MISMATCH"),
            (cargo, rust.replace(b'const GIT_PUBSUB_VERSION: &str = "0.5.85"',
                                 b'const GIT_PUBSUB_VERSION: &str = "0.5.86"'), "RUST_GIT_PUBSUB_VERSION_MISMATCH"),
            (cargo, rust.replace(module.REGISTRY_PUBSUB_SHA.encode(), b"0" * 64, 1), "RUST_REGISTRY_PUBSUB_SHA_MISMATCH"),
            (cargo, rust.replace(module.GIT_PUBSUB_REV_CURRENT.encode(), b"0" * 40, 1),
             "RUST_GIT_PUBSUB_SOURCE_CURRENT_MISMATCH"),
            (cargo, rust.replace(b'const SG_KEY_CACHE_CONTROL_TOPIC: &str = "saorsa-gossip/key-cache-control/v1";',
                                 b'const SG_KEY_CACHE_CONTROL_TOPIC: &str = "other-control-topic";'),
             "RUST_SG_KEY_CACHE_CONTROL_TOPIC_MISMATCH"),
        ):
            with self.subTest(code=code), self.assertRaisesRegex(module.Inconclusive, code):
                module.validate_source_premise(cargo_input, rust_input)

    def test_exact_registry_and_git_producer_sources(self):
        for lock in (LOCK, GIT_LOCK, GIT_LOCK_ACCOUNTING):
            record = fixture()
            record["build_lock_sha256"] = hashlib.sha256(lock).hexdigest()
            self.assertEqual(module.derive(record, lock)["derivation"], "CONSISTENT")
        invalid = (
            GIT_LOCK.replace(module.GIT_PUBSUB_REV_CURRENT.encode(), b"0" * 40, 1),
            # Lookalike repository URL with the exact reviewed revision:
            # the premise is source-bound, not revision-bound alone.
            GIT_LOCK.replace(
                module.GIT_PUBSUB_URL.encode(),
                b"https://github.com/saorsa-labs/saorsa-gossip-mirror.git",
            ),
            GIT_LOCK.replace(b'0.5.85', b'0.5.86'),
            GIT_LOCK + b'checksum="' + module.REGISTRY_PUBSUB_SHA.encode() + b'"\n',
            GIT_LOCK.replace(b'source="', b'unknown="'),
            GIT_LOCK + GIT_LOCK,
            LOCK.replace(module.REGISTRY_PUBSUB_SOURCE.encode(), b'registry+https://example.invalid'),
            LOCK.replace(module.REGISTRY_PUBSUB_SHA.encode(), b"0" * 64),
            # The 0.7.15 registry package (the previous reviewed producer)
            # is not the reviewed producer.
            LOCK.replace(b'0.7.16', b'0.7.15').replace(
                module.REGISTRY_PUBSUB_SHA.encode(),
                b"64c9feb00946e97a97fbae92ee84d2789fc9ae65699e31d78e5f50ba3c557291"),
            # Nor is 0.7.14.
            LOCK.replace(b'0.7.16', b'0.7.14').replace(
                module.REGISTRY_PUBSUB_SHA.encode(),
                b"b84931dfd931a89d9337bf1ce5505f615e02d9eb759d92d503866ccef1763543"),
            # Nor is 0.7.13.
            LOCK.replace(b'0.7.16', b'0.7.13').replace(
                module.REGISTRY_PUBSUB_SHA.encode(),
                b"82e08e56f50398acceb0ea16d1965114a6e640da8250dc739e4cd529b6521126"),
            # Nor is 0.7.12.
            LOCK.replace(b'0.7.16', b'0.7.12').replace(
                module.REGISTRY_PUBSUB_SHA.encode(),
                b"b9914913950f62ab19519bcc37ceac26acac06fe9d000d68ae30ec00191bbdb5"),
            # Nor is 0.7.11.
            LOCK.replace(b'0.7.16', b'0.7.11').replace(
                module.REGISTRY_PUBSUB_SHA.encode(),
                b"64632b933bab2dea51f7ecc3d098eaf95261703373fe4348540b318f9bd97156"),
            # Nor is 0.7.10.
            LOCK.replace(b'0.7.16', b'0.7.10').replace(
                module.REGISTRY_PUBSUB_SHA.encode(),
                b"05eec269fce46e79741510b30edcf4dc87e711b6ad9a948e5a07bf5c1d94560d"),
            # Nor is 0.7.9.
            LOCK.replace(b'0.7.16', b'0.7.9').replace(
                module.REGISTRY_PUBSUB_SHA.encode(),
                b"c350edac6986c50cf0bd1650801ad537edf50aebd85c6a1554ed142e8518945c"),
            # Nor is 0.7.8.
            LOCK.replace(b'0.7.16', b'0.7.8').replace(
                module.REGISTRY_PUBSUB_SHA.encode(),
                b"3d148891d2b62a314be180f4862ce51bb3cb1665c00ecadf517a3e5c1c576b1f"),
            # Nor is 0.7.7.
            LOCK.replace(b'0.7.16', b'0.7.7').replace(
                module.REGISTRY_PUBSUB_SHA.encode(),
                b"351c424795a87fac9d6d2fa2f3d7f0eff8f4eff839c8182e65e85b210c491dae"),
            # Nor is 0.7.6.
            LOCK.replace(b'0.7.16', b'0.7.6').replace(
                module.REGISTRY_PUBSUB_SHA.encode(),
                b"b360dd7663a75ae39dc06e08ddd0b91108d40d1fc2dedbe06a3724cf27433773"),
            # Nor is 0.7.5.
            LOCK.replace(b'0.7.16', b'0.7.5').replace(
                module.REGISTRY_PUBSUB_SHA.encode(),
                b"5f005d9c91695e4d53e46805e6e5b7029b2fb8a3e576f869426c531455a7e762"),
            # Nor is 0.7.4.
            LOCK.replace(b'0.7.16', b'0.7.4').replace(
                module.REGISTRY_PUBSUB_SHA.encode(),
                b"ccc34cd64d4475170dffb845a45b264ebeb2163d13d6ca172251f6c5019ba821"),
            # Nor is 0.7.3.
            LOCK.replace(b'0.7.16', b'0.7.3').replace(
                module.REGISTRY_PUBSUB_SHA.encode(),
                b"dad46f7b2191b48abda97e89011d7a1f20368ec6956192b8b6bfe29bfdce3264"),
            # Nor is 0.7.2.
            LOCK.replace(b'0.7.16', b'0.7.2').replace(
                module.REGISTRY_PUBSUB_SHA.encode(),
                b"9c5f177b48374bccecde0b46eda5f7350fcca2d7dad6a1b9f2828c051de8c215"),
            # Nor is 0.7.1.
            LOCK.replace(b'0.7.16', b'0.7.1').replace(
                module.REGISTRY_PUBSUB_SHA.encode(),
                b"6d56a469e288235a30fa732f597d15f1699182048be13b1876af52211b61a917"),
            # Nor is 0.7.0.
            LOCK.replace(b'0.7.16', b'0.7.0').replace(
                module.REGISTRY_PUBSUB_SHA.encode(),
                b"3ae181125cd16bfdc75744bd2a4f56222837abc771b87ee3cb55147cabd5bdf5"),
            # Nor is 0.6.1.
            LOCK.replace(b'0.7.16', b'0.6.1').replace(
                module.REGISTRY_PUBSUB_SHA.encode(),
                b"e7af6a3a3c7466b2c5f32db7845aeb8c6b4a4515fa81d5673c812c3f760a0394"),
            # Nor is 0.5.97.
            LOCK.replace(b'0.7.16', b'0.5.97').replace(
                module.REGISTRY_PUBSUB_SHA.encode(),
                b"e6d5c8ba47be8bf091220e2eec882915b941e1a4d75f74b734d79c1f72876954"),
            # Nor is 0.5.96.
            LOCK.replace(b'0.7.16', b'0.5.96').replace(
                module.REGISTRY_PUBSUB_SHA.encode(),
                b"38a50439dd6021f2ed922ddc0ab49d2763280673a2efcd273280315eeb252f98"),
            # Nor is 0.5.95 (same pubsub sources as 0.5.96).
            LOCK.replace(b'0.7.16', b'0.5.95').replace(
                module.REGISTRY_PUBSUB_SHA.encode(),
                b"e4a433ec9d2b31bc1f47a12c512c14fb3bdcb765ccd393183d88d5a51948ece6"),
            # Nor is 0.5.94 (same pubsub sources).
            LOCK.replace(b'0.7.16', b'0.5.94').replace(
                module.REGISTRY_PUBSUB_SHA.encode(),
                b"beb6146f3e75f1ffbcc97bc1e69c2a0ba77dc22cfd5736ffd2239c6f596ec75c"),
            # Nor is 0.5.93 (same pubsub sources).
            LOCK.replace(b'0.7.16', b'0.5.93').replace(
                module.REGISTRY_PUBSUB_SHA.encode(),
                b"a127ad3e5303d41dbe36a477b584e6a57821d9ae01445a692cff3c2f58a69920"),
            # Nor is the prior 0.5.92 one.
            LOCK.replace(b'0.7.16', b'0.5.92').replace(
                module.REGISTRY_PUBSUB_SHA.encode(),
                b"63b4b434fcce9f2cd5efb0d502dca6a6b75987c170f93ede8dafa7db3c4fea62"),
            # Nor is 0.5.91.
            LOCK.replace(b'0.7.16', b'0.5.91').replace(
                module.REGISTRY_PUBSUB_SHA.encode(),
                b"f69989fc3f21060f6294a359eb1ca15e0ccede5065bb8f92d75ed8fa703867e6"),
            # Nor is 0.5.90.
            LOCK.replace(b'0.7.16', b'0.5.90').replace(
                module.REGISTRY_PUBSUB_SHA.encode(),
                b"ae450e28dd005cd606e006815fde51e515c6c0dc671a94e5fc044e35228320b0"),
            # Nor is 0.5.89.
            LOCK.replace(b'0.7.16', b'0.5.89').replace(
                module.REGISTRY_PUBSUB_SHA.encode(),
                b"f3bec1a8233738b93f847040e7618e4f06d1e275e002845e558fef956412edb6"),
            # Nor is 0.5.88.
            LOCK.replace(b'0.7.16', b'0.5.88').replace(
                module.REGISTRY_PUBSUB_SHA.encode(),
                b"accb179096680e311f03bca8639769370aca089e70db7cf5e8450690ffbc4097"),
            # Nor is 0.5.87.
            LOCK.replace(b'0.7.16', b'0.5.87').replace(
                module.REGISTRY_PUBSUB_SHA.encode(),
                b"d3d61f1e611205b38c896d61c7082d3c18f804a5417e02c28a6dcf3c954f3502"),
            # Nor is the earlier 0.5.86 one.
            LOCK.replace(b'0.7.16', b'0.5.86').replace(
                module.REGISTRY_PUBSUB_SHA.encode(),
                b"6325b0efd16dc1d1cafc33da30921bd6bf9009026ca36906dcc3eac73225aa82"),
        )
        for lock in invalid:
            record = fixture()
            record["build_lock_sha256"] = hashlib.sha256(lock).hexdigest()
            with self.subTest(lock_sha256=record["build_lock_sha256"]), self.assertRaisesRegex(
                module.Inconclusive, "PRODUCER_PIN_MISMATCH"
            ):
                module.derive(record, lock)

    def test_actual_positive_arithmetic_and_absent_zero(self):
        result = module.derive(module.parse(output(fixture())), LOCK)
        self.assertEqual(result["derivation"], "CONSISTENT")
        self.assertEqual(result["arms"]["D5"]["bus_eager_attempt_KiB_per_s"], 100 / 10 / 1024)
        self.assertEqual(result["arms"]["O5"]["bus_eager_attempt_bytes"], 0)

    def test_present_zero_is_distinct(self):
        r = fixture()
        for cut in ("t0", "t1"):
            row = copy.deepcopy(r["samples"]["D5"]["t0"]["egress"]["outbound_by_topic_named"][0])
            r["samples"]["O5"][cut]["egress"]["outbound_by_topic_named"] = [row]
        self.assertTrue(module.derive(r, LOCK)["arms"]["O5"]["bus_row_present_t1"])

    def test_counter_regression_rejected(self):
        r = fixture()
        r["samples"]["D5"]["t0"]["egress"]["outbound_by_topic_named"][0]["outbound"]["eager"]["bytes"] = 101
        with self.assertRaisesRegex(module.Inconclusive, "COUNTER_DECREASE"):
            module.derive(r, LOCK)

    def test_full_key_projection_alias_rejected(self):
        r = fixture()
        r["universe"].append({"name": "alias", "full_id_hex": module.BUS + "1" * 48, "topic_id_hex8": module.BUS})
        with self.assertRaisesRegex(module.Inconclusive, "NONINJECTIVE_UNIVERSE"):
            module.derive(r, LOCK)

    def test_peer_scores_are_diagnostic_and_zero_default_fails(self):
        r = fixture()
        for cut in ("t0", "t1"):
            r["samples"]["D5"][cut]["stages"]["peer_scores"] = []
        self.assertEqual(module.derive(r, LOCK)["derivation"], "CONSISTENT")
        r["samples"]["D5"]["t1"]["egress"]["outbound_by_topic_named"][0]["outbound"]["eager"]["bytes"] = 0
        self.assertEqual(module.derive(r, LOCK)["oracle_failures"], ["D5_DISSEMINATION_ORACLE"])

    def test_ihave_only_is_active_default_dissemination(self):
        r = fixture()
        row = r["samples"]["D5"]["t1"]["egress"]["outbound_by_topic_named"][0]["outbound"]
        row["eager"] = {"msgs": 0, "bytes": 0}
        row["ihave"] = {"msgs": 1, "bytes": 64}
        self.assertEqual(module.derive(r, LOCK)["derivation"], "CONSISTENT")

    def test_mixed_default_dissemination_remains_consistent(self):
        r = fixture()
        row = r["samples"]["D5"]["t1"]["egress"]["outbound_by_topic_named"][0]["outbound"]
        row["ihave"] = {"msgs": 1, "bytes": 64}
        self.assertEqual(module.derive(r, LOCK)["derivation"], "CONSISTENT")

    def test_nonzero_optout_is_failure(self):
        r = fixture()
        r["samples"]["O5"]["t1"]["egress"]["outbound_by_topic_named"] = copy.deepcopy(r["samples"]["D5"]["t1"]["egress"]["outbound_by_topic_named"])
        self.assertEqual(module.derive(r, LOCK)["oracle_failures"], ["O5_BUS_EGRESS_ORACLE"])

    def test_each_non_eager_optout_bus_kind_is_failure(self):
        for kind in ("ihave", "iwant", "anti_entropy"):
            with self.subTest(kind=kind):
                r = fixture()
                row = copy.deepcopy(r["samples"]["D5"]["t0"]["egress"]["outbound_by_topic_named"][0])
                row["outbound"][kind] = {"msgs": 1, "bytes": 64}
                r["samples"]["O5"]["t1"]["egress"]["outbound_by_topic_named"].append(row)
                self.assertEqual(module.derive(r, LOCK)["oracle_failures"], ["O5_BUS_EGRESS_ORACLE"])

    def test_reserved_control_topic_is_declared_and_data_plane_zero(self):
        self.assertEqual(module.derive(fixture(), LOCK)["derivation"], "CONSISTENT")

        missing = fixture()
        missing["universe"] = [row for row in missing["universe"] if row["topic_id_hex8"] != module.CONTROL]
        with self.assertRaisesRegex(module.Inconclusive, "UNEXPECTED_OR_DUPLICATE_TOPIC"):
            module.derive(missing, LOCK)

        for arm in ("D5", "O5"):
            for kind in module.KINDS:
                for field in ("msgs", "bytes"):
                    with self.subTest(arm=arm, kind=kind, field=field):
                        r = fixture()
                        control = r["samples"][arm]["t1"]["egress"]["outbound_by_topic_named"][-1]
                        control["outbound"][kind][field] = 1
                        result = module.derive(r, LOCK)
                        self.assertEqual(result["derivation"], "FAIL")
                        self.assertEqual(result["oracle_failures"], [arm + "_RESERVED_TOPIC_DATA_PLANE"])

    def test_unexpected_topic_cannot_be_counted_as_zero(self):
        r = fixture()
        r["samples"]["O5"]["t1"]["egress"]["outbound_by_topic_named"] = [{"topic_id_hex8": "fe" * 8}]
        with self.assertRaisesRegex(module.Inconclusive, "UNEXPECTED_OR_DUPLICATE_TOPIC"):
            module.derive(r, LOCK)

    def test_membership_change_and_overflow_refused(self):
        for mutation, code in (("membership", "MEMBERSHIP_CHANGED"), ("overflow", "REPAIR_OVERFLOW")):
            with self.subTest(mutation=mutation):
                r = fixture()
                if mutation == "membership":
                    r["samples"]["D5"]["t1"]["egress"]["subscribed_topics"] = []
                else:
                    r["samples"]["O5"]["t1"]["egress"]["egress_budget"]["repair"]["tracking_overflow"] = 1
                with self.assertRaisesRegex(module.Inconclusive, code):
                    module.derive(r, LOCK)

    def test_lock_mismatch_refused(self):
        with self.assertRaisesRegex(module.Inconclusive, "BUILD_LOCK_MISMATCH"):
            module.derive(fixture(), LOCK + b"\n")

    def test_truncated_duplicate_foreign_output_refused(self):
        good = output(fixture())
        for bad in (b"\n".join(good.splitlines()[:-1]), good + good.splitlines()[-1] + b"\n", good.replace(module.SELECTOR.encode(), b"foreign::test")):
            with self.subTest(raw=hashlib.sha256(bad).hexdigest()), self.assertRaises(module.Inconclusive):
                module.parse(bad)

    def test_shutdown_recapture_refused(self):
        lines = output(fixture()).splitlines()
        final = json.loads(lines[-1][len(module.PREFIX):])
        final["samples"]["O5"]["t1"]["egress"]["subscribed_topics"] = [{"topic_id_hex8": module.BUS}]
        lines[-1] = module.PREFIX + json.dumps(final).encode()
        with self.assertRaisesRegex(module.Inconclusive, "POST_SHUTDOWN_RECAPTURE"):
            module.parse(b"\n".join(lines))

    def test_boolean_counter_refused(self):
        r = fixture()
        r["load"]["sent"] = True
        with self.assertRaisesRegex(module.Inconclusive, "INVALID_COUNTER"):
            module.derive(r, LOCK)

    def test_literal_graph_and_full_peer_sets(self):
        for mutation in ("graph", "mapping", "unknown", "duplicate", "reverse", "extra", "short"):
            r = fixture(); t = r["topology"]
            if mutation == "graph": t["expected_allowed"]["G5"] = ["W5"]
            elif mutation == "mapping": t["peer_ids"]["G5"] = "ff" * 32
            elif mutation == "unknown": t["observations"]["t1"]["D5"]["admitted"].append("ff" * 32)
            elif mutation == "duplicate": t["observations"]["pre_cut"]["G5"]["admitted"] *= 2
            elif mutation == "reverse": del t["suppression"]["W5|G5"]
            elif mutation == "extra": t["suppression"]["G5|D5"] = t["suppression"]["G5|W5"]
            else: t["peer_ids"]["D5"] = "22" * 8
            with self.subTest(mutation=mutation), self.assertRaises(module.Inconclusive): module.derive(r, LOCK)

    def test_suppression_identity_clock_and_literal_margin(self):
        for mutation in ("refresh", "stable", "age", "ttl", "margin", "expired", "bool", "overflow", "notlive", "checkoutside"):
            r = fixture(); row = r["topology"]["suppression"]["O5|D5"]; c = row["final_check"]
            if mutation == "refresh": c["set_at_ns"] += 1
            elif mutation == "stable": row["set_at_stable"] = False
            elif mutation == "age": c["age_ns"] += 1
            elif mutation == "ttl": row["ttl_ns"] += 1
            elif mutation == "margin": row["margin_ns"] = 0
            elif mutation == "expired":
                c.update(begin_ns=116_000_000_100, check_ns=116_000_000_100, end_ns=116_000_000_100, age_ns=116_000_000_000)
            elif mutation == "bool": c["age_ns"] = True
            elif mutation == "overflow": c["age_ns"] = 2**64
            elif mutation == "notlive": c["live"] = False
            else: c["check_ns"] = c["end_ns"] + 1
            with self.subTest(mutation=mutation), self.assertRaises(module.Inconclusive): module.derive(r, LOCK)

    def test_both_cut_brackets_and_interval_order(self):
        for mutation in ("earlyfinal", "latepre", "unionD", "unionO", "reverse", "cutbool"):
            r = fixture()
            if mutation == "earlyfinal": r["topology"]["suppression"]["G5|W5"]["final_check"]["begin_ns"] = 0
            elif mutation == "latepre": r["topology"]["observations"]["pre_cut"]["W5"]["end_ns"] = 3_000_000_000
            elif mutation == "unionD": r["samples"]["D5"]["t1"]["end_ns"] = 14_000_000_000
            elif mutation == "unionO": r["samples"]["O5"]["t0"]["begin_ns"] = 0
            elif mutation == "reverse": r["samples"]["O5"]["t0"]["end_ns"] = 0
            else: r["samples"]["D5"]["t0"]["begin_ns"] = False
            with self.subTest(mutation=mutation), self.assertRaises(module.Inconclusive): module.derive(r, LOCK)

    def test_phase_topology_recapture_and_old_schema_refused(self):
        for index, field in ((1, "pre"), (2, "final"), (3, "identity")):
            lines = output(fixture()).splitlines()
            r = json.loads(lines[index][len(module.PREFIX):])
            if field == "pre": r["topology"]["observations"]["pre_cut"]["G5"]["end_ns"] += 1
            elif field == "final": r["topology"]["suppression"]["D5|O5"]["set_at_stable"] = False
            else: r["topology"]["peer_ids"]["G5"] = "ff" * 32
            lines[index] = module.PREFIX + json.dumps(r).encode()
            with self.subTest(field=field), self.assertRaises(module.Inconclusive): module.parse(b"\n".join(lines))
        r = fixture(); r["schema"] = 1
        with self.assertRaises(module.Inconclusive): module.derive(r, LOCK)
        with self.assertRaises(module.Inconclusive): module.parse(output(r))

    def test_exact_shaping_operations_and_timestamp_binding(self):
        for mutation in ("missing", "extra", "reverseclose", "failed", "binding", "timestamp", "order", "boolean"):
            r = fixture(); ops = r["topology"]["operations"]
            if mutation == "missing": del ops["D5|O5"]
            elif mutation == "extra": ops["W5|G5"] = {}
            elif mutation == "reverseclose": ops["G5|W5"]["reverse_disconnect"] = {}
            elif mutation == "failed": ops["G5|W5"]["forward_disconnect"]["result"] = "Err"
            elif mutation == "binding": ops["D5|O5"]["reverse_install"]["peer_id"] = "ff" * 32
            elif mutation == "timestamp": ops["G5|W5"]["reverse_install"]["set_at_ns"] = 99
            elif mutation == "order": ops["G5|W5"]["forward_disconnect"]["begin_ns"] = 99
            else: ops["G5|W5"]["reverse_install"]["set_at_ns"] = True
            with self.subTest(mutation=mutation), self.assertRaises(module.Inconclusive): module.derive(r, LOCK)

    def test_operation_capture_cannot_be_replaced(self):
        lines = output(fixture()).splitlines()
        r = json.loads(lines[1][len(module.PREFIX):])
        r["topology"]["operations"]["G5|W5"]["forward_disconnect"]["result"] = "Err"
        lines[1] = module.PREFIX + json.dumps(r).encode()
        with self.assertRaisesRegex(module.Inconclusive, "TOPOLOGY_IDENTITY_DRIFT"):
            module.parse(b"\n".join(lines))

    def test_generator_ancillary_preserves_exact_derivation(self):
        plain = fixture()
        expected = module.derive(module.parse(output(plain)), LOCK)
        for diagnostic in (None, {}, {"schema": 1, "role": "G5", "cuts": {},
                "load_returns": [{"ordinal": i, "reported_fanout": 3,
                    "attempted": 2, "succeeded": i % 3} for i in range(200)],
                "load_interpretation": None}):
            with self.subTest(diagnostic_type=type(diagnostic).__name__):
                enriched = copy.deepcopy(plain)
                enriched["generator_diagnostics"] = diagnostic
                self.assertEqual(module.derive(module.parse(output(enriched)), LOCK), expected)
                self.assertNotEqual(hashlib.sha256(output(enriched)).digest(), hashlib.sha256(output(plain)).digest())

    def test_generator_ancillary_cannot_relax_existing_oracles(self):
        for mutation in ("missing", "default_zero", "optout_nonzero"):
            record = fixture()
            if mutation == "missing":
                for cut in ("t0", "t1"):
                    record["samples"]["D5"][cut]["egress"]["outbound_by_topic_named"] = []
            elif mutation == "default_zero":
                record["samples"]["D5"]["t1"]["egress"]["outbound_by_topic_named"][0]["outbound"]["eager"]["bytes"] = 0
            else:
                record["samples"]["O5"]["t1"]["egress"]["outbound_by_topic_named"] = copy.deepcopy(record["samples"]["D5"]["t1"]["egress"]["outbound_by_topic_named"])
            enriched = copy.deepcopy(record)
            enriched["generator_diagnostics"] = {"schema": 1, "role": "G5", "cuts": {},
                "load_returns": [{"ordinal": i, "reported_fanout": 2, "attempted": 2, "succeeded": 2} for i in range(200)],
                "load_interpretation": {"attempted": 400, "send_stage_succeeded": 400,
                    "zero_attempt_calls": 0, "attempted_without_send_stage_success_calls": 0}}
            with self.subTest(mutation=mutation):
                if mutation == "missing":
                    for candidate in (record, enriched):
                        with self.assertRaisesRegex(module.Inconclusive, "POSITIVE_BUS_ROW_ABSENT"):
                            module.derive(module.parse(output(candidate)), LOCK)
                else:
                    expected = module.derive(module.parse(output(record)), LOCK)
                    self.assertEqual(expected["derivation"], "FAIL")
                    self.assertEqual(module.derive(module.parse(output(enriched)), LOCK), expected)

    def test_generator_ancillary_shutdown_recapture_refused(self):
        record = fixture()
        record["generator_diagnostics"] = {"schema": 1, "role": "G5", "cuts": {},
            "load_returns": [], "load_interpretation": None}
        lines = output(record).splitlines()
        final = json.loads(lines[-1][len(module.PREFIX):])
        final["generator_diagnostics"]["load_returns"].append({"ordinal": 0, "reported_fanout": 2, "attempted": 2, "succeeded": 2})
        lines[-1] = module.PREFIX + json.dumps(final).encode()
        with self.assertRaisesRegex(module.Inconclusive, "POST_SHUTDOWN_RECAPTURE"):
            module.parse(b"\n".join(lines))


if __name__ == "__main__":
    unittest.main()
