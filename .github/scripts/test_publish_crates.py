#!/usr/bin/env python3
"""Offline tests for publish_crates.py: crates.io and cargo publish are mocked."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import shutil
import sys
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).with_name("publish_crates.py")
spec = importlib.util.spec_from_file_location("publish_crates", SCRIPT)
publish_crates = importlib.util.module_from_spec(spec)
spec.loader.exec_module(publish_crates)

TOKEN = "cio-secret-test-token"
V = "1.2.3"


def package(name, *deps, publish=None):
    """A `cargo metadata` package; each dep is a name or (name, kind, req)."""
    dependencies = [{"name": "serde", "kind": None, "req": "^1"}]
    for dep in deps:
        dep_name, kind, req = dep if isinstance(dep, tuple) else (dep, None, f"={V}")
        dependencies.append(
            {"name": dep_name, "kind": kind, "req": req, "path": f"/ws/{dep_name}"})
    return {"name": name, "version": V, "publish": publish,
            "manifest_path": f"/ws/{name}/Cargo.toml", "dependencies": dependencies}


def names(*packages):
    return [name for name, _ in publish_crates.publish_order({"packages": list(packages)})]


class PublishOrderTests(unittest.TestCase):
    def test_dependencies_come_first_and_x0x_last(self):
        self.assertEqual(
            names(package("x0x", "x0x-a", "x0x-b"), package("x0x-a", "x0x-b"),
                  package("x0x-b"), package("x0x-unrelated")),
            ["x0x-b", "x0x-a", "x0x-unrelated", "x0x"])

    def test_unpublishable_members_are_excluded(self):
        self.assertEqual(
            names(package("x0x"), package("harness", "x0x", publish=[]),
                  package("private", publish=["other"]),
                  package("listed", publish=["crates-io"])),
            ["listed", "x0x"])

    def test_dev_dependency_counts_only_with_a_version(self):
        self.assertEqual(names(package("a", ("b", "dev", f"={V}")), package("b")), ["b", "a"])
        self.assertEqual(
            names(package("a", ("b", "dev", "*")), package("b", "a")), ["a", "b"])

    def test_dependency_on_unpublishable_member_fails(self):
        with self.assertRaisesRegex(publish_crates.PublishError, "x0x depends on harness"):
            names(package("x0x", "harness"), package("harness", publish=[]))

    def test_cycle_fails(self):
        with self.assertRaisesRegex(publish_crates.PublishError, "cycle among a, b"):
            names(package("a", "b"), package("b", "a"))

    @unittest.skipUnless(shutil.which("cargo"), "cargo is required to read the workspace")
    def test_this_workspace(self):
        metadata = publish_crates.workspace_metadata()
        order = [name for name, _ in publish_crates.publish_order(metadata)]
        self.assertEqual(
            set(order), {p["name"] for p in metadata["packages"] if p["publish"] != []})
        self.assertEqual(order[-1], "x0x")
        self.assertNotIn("x0x-test-harness", order)
        self.assertLess(order.index("x0x-api"), order.index("x0x-client"))
        self.assertLess(order.index("x0x-identity"), order.index("x0x-client"))
        self.assertLess(order.index("x0x-api"), order.index("x0x-gui"))


class LookupTests(unittest.TestCase):
    def lookup(self, **urlopen):
        with mock.patch.object(publish_crates.urllib.request, "urlopen", **urlopen) as opened, \
                contextlib.redirect_stdout(io.StringIO()):
            return publish_crates.is_published("x0x-api", V), opened

    def test_queries_the_exact_version_with_a_user_agent(self):
        body = io.BytesIO(json.dumps({"version": {"num": V}}).encode())
        result, opened = self.lookup(return_value=body)
        self.assertIs(result, True)
        request = opened.call_args.args[0]
        self.assertEqual(request.full_url, f"https://crates.io/api/v1/crates/x0x-api/{V}")
        self.assertIn("x0x-release-ci", request.get_header("User-agent"))

    def test_404_and_failed_lookups_are_not_published(self):
        def http(code):
            return urllib.error.HTTPError("url", code, "reason", {}, io.BytesIO())

        self.assertIs(self.lookup(side_effect=http(404))[0], False)
        self.assertIs(self.lookup(side_effect=http(503))[0], False)
        self.assertIs(self.lookup(side_effect=urllib.error.URLError("down"))[0], False)
        self.assertIs(self.lookup(return_value=io.BytesIO(b"not json"))[0], False)


class PublishLoopTests(unittest.TestCase):
    METADATA = {"packages": [package("x0x", "x0x-api"), package("x0x-api")]}

    def run_main(self, visible, publishes=(), token=TOKEN, argv=()):
        """Run main() against scripted crates.io answers and cargo results.

        Returns (status, output, events); events holds each lookup, publish
        and sleep in the order it happened.
        """
        events = []
        answers, results = iter(visible), iter(publishes)

        def is_published(name, version):
            self.assertEqual(version, V)
            events.append(("lookup", name))
            return next(answers)

        def cargo_publish(name):
            events.append(("publish", name))
            return next(results)

        output = io.StringIO()
        with mock.patch.multiple(
                publish_crates, is_published=is_published, cargo_publish=cargo_publish,
                workspace_metadata=lambda: self.METADATA), \
                mock.patch.object(publish_crates.time, "sleep",
                                  lambda seconds: events.append(("sleep", seconds))), \
                mock.patch.dict(os.environ, {"CARGO_REGISTRY_TOKEN": token}), \
                mock.patch.object(sys, "argv", ["publish_crates.py", *argv]), \
                contextlib.redirect_stdout(output):
            status = publish_crates.main()
        self.assertNotIn(TOKEN, output.getvalue())
        return status, output.getvalue(), events

    def test_waits_for_each_crate_before_the_next(self):
        status, _, events = self.run_main(
            visible=[False, False, True, False, True], publishes=[(0, ""), (0, "")])
        self.assertEqual(status, 0)
        self.assertEqual(events, [
            ("lookup", "x0x-api"), ("publish", "x0x-api"),
            ("lookup", "x0x-api"), ("sleep", 30), ("lookup", "x0x-api"),
            ("lookup", "x0x"), ("publish", "x0x"), ("lookup", "x0x")])

    def test_present_version_is_skipped(self):
        status, output, events = self.run_main(
            visible=[True, False, True], publishes=[(0, "")])
        self.assertEqual(status, 0)
        self.assertEqual([e for e in events if e[0] == "publish"], [("publish", "x0x")])
        self.assertIn(f"x0x-api {V} is already on crates.io; skipped", output)

    def test_already_published_errors_are_success(self):
        for message in (f"error: crate x0x-api@{V} already exists on crates.io index",
                        f"error: crate version `{V}` is already uploaded"):
            with self.subTest(message=message):
                status, _, _ = self.run_main(
                    visible=[False, True, True], publishes=[(101, message)])
                self.assertEqual(status, 0)

    def test_publish_failure_stops_and_explains_token_scope(self):
        status, output, events = self.run_main(
            visible=[False], publishes=[(101, "error: 403 Forbidden")])
        self.assertEqual(status, 1)
        self.assertEqual(events, [("lookup", "x0x-api"), ("publish", "x0x-api")])
        self.assertIn("::error::cargo publish -p x0x-api failed (exit 101)", output)
        self.assertIn("publish-new", output)
        self.assertIn("owns x0x-api", output)

    def test_visibility_wait_is_bounded(self):
        attempts = publish_crates.VISIBLE_ATTEMPTS
        status, output, events = self.run_main(
            visible=[False] * (1 + attempts), publishes=[(0, "")])
        self.assertEqual(status, 1)
        self.assertEqual(sum(e[1] for e in events if e[0] == "sleep"), 300)
        self.assertNotIn(("publish", "x0x"), events)
        self.assertIn(f"::error::crates.io did not list x0x-api {V} within ~5 min", output)

    def test_empty_token_fails_before_any_work(self):
        for token in ("", " \n"):
            with self.subTest(token=token):
                status, output, events = self.run_main(visible=[], token=token)
                self.assertEqual((status, events), (1, []))
                self.assertIn("::error::CARGO_REGISTRY_TOKEN is empty", output)
                self.assertIn("publish-new", output)
                self.assertIn("publish-update", output)

    def test_print_order_needs_no_token_and_publishes_nothing(self):
        status, output, events = self.run_main(visible=[], token="", argv=["--print-order"])
        self.assertEqual((status, output, events), (0, f"x0x-api {V}\nx0x {V}\n", []))


class CargoCommandTests(unittest.TestCase):
    def test_publish_is_locked_and_output_is_streamed_and_returned(self):
        process = mock.Mock(stdout=io.StringIO("one\ntwo\n"))
        process.wait.return_value = 101
        output = io.StringIO()
        with mock.patch.object(publish_crates.subprocess, "Popen",
                               return_value=process) as popen, \
                contextlib.redirect_stdout(output):
            result = publish_crates.cargo_publish("x0x-api")
        self.assertEqual(popen.call_args.args[0],
                         ["cargo", "publish", "-p", "x0x-api", "--locked"])
        self.assertEqual(result, (101, "one\ntwo\n"))
        self.assertEqual(output.getvalue(), "one\ntwo\n")


if __name__ == "__main__":
    unittest.main()
