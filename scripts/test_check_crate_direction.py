#!/usr/bin/env python3
"""Tests for scripts/check-crate-direction.py on synthetic trees and metadata."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("crate_direction", ROOT / "scripts/check-crate-direction.py")
CHECK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECK)

WS = "/ws"


def package(name, path, deps=()):
    return {
        "id": f"path+file://{path}#{name}@0.1.0",
        "name": name,
        "manifest_path": f"{path}/Cargo.toml",
        "dependencies": [
            {"name": dep, "source": None, "kind": kind, "path": dep_path}
            for dep, dep_path, kind in deps
        ],
    }


def metadata(*packages):
    return {
        "workspace_root": WS,
        "workspace_members": [p["id"] for p in packages],
        "packages": list(packages),
    }


class SyntheticTree:
    def __init__(self, test):
        self.temp = tempfile.TemporaryDirectory()
        test.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def write(self, rel, text):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def allow(self, *lines):
        self.write(CHECK.ALLOWLIST, "".join(f"{line}\n" for line in lines))

    def violations(self):
        return CHECK.check_sources(self.root, CHECK.load_allowlist(self.root))


class ScanTests(unittest.TestCase):
    def paths(self, text, root="crate"):
        return [p for p, _ in CHECK.scan_text(text, root)]

    def test_plain_use(self):
        self.assertEqual(self.paths("use crate::server::X;"), ["crate::server::X"])

    def test_grouped_nested_multiline(self):
        text = "use crate::{\n    a,\n    b::{c, d as e, self},\n    f::*,\n};\n"
        found = CHECK.scan_text(text, "crate")
        self.assertEqual(
            found,
            [("crate::a", 2), ("crate::b::c", 3), ("crate::b::d", 3), ("crate::b", 3), ("crate::f::*", 4)],
        )

    def test_expression_path_and_turbofish(self):
        text = "let n = crate::upgrade::apply::f(x) + crate::Foo::<T>::new();"
        self.assertEqual(self.paths(text), ["crate::upgrade::apply::f", "crate::Foo"])

    def test_comments_strings_and_visibility_are_ignored(self):
        text = (
            "// crate::a::B\n/* crate::c /* nested */ crate::d */\n"
            'let s = "crate::e"; let r = r#"crate::f"#; let b = b"crate::g";\n'
            "pub(crate) fn h<'a>(x: &'a str) -> char { '\"' }\n"
            "macro_rules! m { () => { $crate::k } }\n"
        )
        self.assertEqual(self.paths(text), [])

    def test_malformed_group_terminates(self):
        self.assertIn("crate::b", self.paths("use crate::{a::<T>, b};"))

    def test_x0x_paths(self):
        text = "use x0x::{server::run, cli::Ok};\nlet v = ::x0x::VERSION;"
        self.assertEqual(self.paths(text, "x0x"), ["x0x::server::run", "x0x::cli::Ok", "x0x::VERSION"])


class SourceTests(unittest.TestCase):
    def setUp(self):
        self.tree = SyntheticTree(self)

    def test_clean_tree_passes(self):
        self.tree.write(
            "src/cli/mod.rs",
            "use crate::cli::commands::x;\nmod tests {\n    use super::*;\n}\n",
        )
        self.tree.write("src/cli/commands/find.rs", "fn f() { super::identity::g(); }\n")
        self.tree.write("src/bin/x0x.rs", "use x0x::cli::run;\n")
        self.tree.write("src/bin/x0xd.rs", "use x0x::server::serve;\n")
        self.assertEqual(self.tree.violations(), [])

    def assert_violation(self, rel, line, path):
        self.assertIn((rel, line, path), [(v.file, v.line, v.path) for v in self.tree.violations()])

    def test_plain_use_violation(self):
        self.tree.write("src/cli/commands/new.rs", "\nuse crate::server::X;\n")
        self.assert_violation("src/cli/commands/new.rs", 2, "crate::server::X")

    def test_grouped_import_violation(self):
        self.tree.write("src/cli/commands/new.rs", "use crate::{\n    cli::Ok,\n    storage::{a,\n  b}};\n")
        self.assert_violation("src/cli/commands/new.rs", 3, "crate::storage::a")
        self.assert_violation("src/cli/commands/new.rs", 4, "crate::storage::b")
        self.assertEqual(len(self.tree.violations()), 2)

    def test_expression_violation(self):
        self.tree.write("src/cli/commands/new.rs", "fn f() { let _ = crate::upgrade::journal::read(); }\n")
        self.assert_violation("src/cli/commands/new.rs", 1, "crate::upgrade::journal::read")

    def test_bin_violation(self):
        self.tree.write("src/bin/new-tool.rs", "use x0x::server::serve;\n")
        self.assert_violation("src/bin/new-tool.rs", 1, "x0x::server::serve")

    def test_allowlist_is_per_file_and_by_prefix(self):
        self.tree.write("src/cli/commands/a.rs", "use crate::upgrade::apply::f;\n")
        self.tree.write("src/cli/commands/b.rs", "use crate::upgrade::apply::f;\n")
        self.tree.allow("src/cli/commands/a.rs crate::upgrade::apply")
        self.assertEqual(
            [(v.file, v.path) for v in self.tree.violations()],
            [("src/cli/commands/b.rs", "crate::upgrade::apply::f")],
        )

    def test_prefix_does_not_match_sibling_name(self):
        self.tree.write("src/cli/commands/a.rs", "use crate::apiary::X;\n")
        self.tree.allow("src/cli/commands/a.rs crate::api")
        self.assertEqual(len(self.tree.violations()), 2)

    def test_stale_allowlist_entry_fails(self):
        self.tree.write("src/cli/mod.rs", "\n")
        self.tree.allow("src/cli/mod.rs crate::server")
        self.assertEqual([v.reason for v in self.tree.violations()], ["stale allowlist entry: remove it"])

    def test_malformed_allowlist_line_is_rejected(self):
        with self.assertRaises(ValueError):
            CHECK.parse_allowlist("src/cli/mod.rs\n")

    def test_generated_allowlist_round_trips(self):
        self.tree.write("src/cli/mod.rs", "use crate::{api, storage::x};\n")
        text = CHECK.render_allowlist(CHECK.find_couplings(self.tree.root))
        self.tree.write(CHECK.ALLOWLIST, text)
        self.assertEqual(self.tree.violations(), [])
        self.assertEqual(len(CHECK.load_allowlist(self.tree.root)), 2)

    def test_super_escaping_cli_root_fails(self):
        self.tree.write("src/cli/mod.rs", "use super::server::X;\nuse super::*;\n")
        self.assert_violation("src/cli/mod.rs", 1, "crate::server::X")
        self.assert_violation("src/cli/mod.rs", 2, "crate::*")
        self.assertEqual(len(self.tree.violations()), 2)

    def test_super_escaping_from_nested_module_fails(self):
        self.tree.write(
            "src/cli/commands/new.rs",
            (
                "use super::super::super::server::X;\n"
                "use super::super::{super::storage::Y, DaemonClient};\n"
                "mod tests {\n"
                "    use super::*;\n"
                "    use super::super::super::super::error::IdentityError;\n"
                "}\n"
            ),
        )
        self.assert_violation("src/cli/commands/new.rs", 1, "crate::server::X")
        self.assert_violation("src/cli/commands/new.rs", 2, "crate::storage::Y")
        self.assert_violation("src/cli/commands/new.rs", 5, "crate::error::IdentityError")
        self.assertEqual(len(self.tree.violations()), 3)

    def test_super_staying_inside_cli_passes(self):
        self.tree.write(
            "src/cli/mod.rs",
            "use super::cli::commands::x;\nmod tests {\n    use super::*;\n}\n",
        )
        self.tree.write(
            "src/cli/commands/new.rs",
            "use super::identity::f;\nuse super::super::DaemonClient;\n",
        )
        self.assertEqual(self.tree.violations(), [])

    def test_use_crate_as_alias_fails(self):
        self.tree.write(
            "src/cli/commands/new.rs",
            "use crate as root;\nuse root::server::X;\n",
        )
        self.assert_violation("src/cli/commands/new.rs", 1, "crate")
        self.assert_violation("src/cli/commands/new.rs", 2, "crate::server::X")
        self.assertEqual(len(self.tree.violations()), 2)

    def test_use_x0x_as_alias_in_bin_fails(self):
        self.tree.write(
            "src/bin/new-tool.rs",
            "use x0x as core_crate;\nuse core_crate::server::serve;\n",
        )
        self.assert_violation("src/bin/new-tool.rs", 1, "x0x")
        self.assert_violation("src/bin/new-tool.rs", 2, "x0x::server::serve")
        self.assertEqual(len(self.tree.violations()), 2)

    def test_use_super_as_alias_escaping_cli_fails(self):
        self.tree.write("src/cli/mod.rs", "use super as root;\nuse root::server::X;\n")
        self.assert_violation("src/cli/mod.rs", 1, "crate")
        self.assert_violation("src/cli/mod.rs", 2, "crate::server::X")
        self.assertEqual(len(self.tree.violations()), 2)


class MetadataTests(unittest.TestCase):
    core = package("x0x", WS)

    def test_today_shape_passes(self):
        harness = package("x0x-test-harness", f"{WS}/tests/harness", [("x0x", WS, None)])
        self.assertEqual(CHECK.check_metadata(metadata(self.core, harness)), [])

    def test_allowed_direction_passes(self):
        api = package("x0x-api", f"{WS}/crates/x0x-api")
        core = package("x0xd", WS, [("x0x-api", f"{WS}/crates/x0x-api", None)])
        self.assertEqual(CHECK.check_metadata(metadata(core, api)), [])

    def test_normal_edge_fails(self):
        api = package("x0x-api", f"{WS}/crates/x0x-api", [("x0x", WS, None)])
        errors = CHECK.check_metadata(metadata(self.core, api))
        self.assertEqual(len(errors), 1)
        self.assertIn("x0x-api reaches the core", errors[0])

    def test_dev_dependency_edge_fails(self):
        client = package("x0x-client", f"{WS}/crates/x0x-client", [("x0x", WS, "dev")])
        errors = CHECK.check_metadata(metadata(self.core, client))
        self.assertEqual(len(errors), 1)
        self.assertIn("-[dev]-> x0x", errors[0])

    def test_build_dependency_edge_fails(self):
        gui = package("x0x-gui", f"{WS}/crates/x0x-gui", [("x0x", WS, "build")])
        self.assertEqual(len(CHECK.check_metadata(metadata(self.core, gui))), 1)

    def test_transitive_edge_fails(self):
        cli = package("x0x-cli", f"{WS}/crates/x0x-cli", [("helper", f"{WS}/tools/helper", None)])
        helper = package("helper", f"{WS}/tools/helper", [("x0x-test-harness", f"{WS}/tests/harness", "dev")])
        harness = package("x0x-test-harness", f"{WS}/tests/harness", [("x0x", WS, None)])
        errors = CHECK.check_metadata(metadata(self.core, cli, helper, harness))
        self.assertEqual(len(errors), 1)
        self.assertIn("x0x-cli -[normal]-> helper -[dev]-> x0x-test-harness -[normal]-> x0x", errors[0])

    def test_facade_under_crates_is_permissive(self):
        core = package("x0xd", WS)
        facade = package("x0x", f"{WS}/crates/x0x", [("x0xd", WS, None)])
        errors = CHECK.check_metadata(metadata(core, facade))
        self.assertEqual(len(errors), 1)
        self.assertIn("x0x reaches the core", errors[0])

    def test_registry_core_dependency_fails(self):
        api = package("x0x-api", f"{WS}/crates/x0x-api")
        api["dependencies"].append({"name": "x0xd", "source": "registry+https://github.com/rust-lang/crates.io-index", "kind": None, "path": None})
        self.assertEqual(len(CHECK.check_metadata(metadata(self.core, api))), 1)

    def test_registry_x0x_dependency_fails(self):
        api = package("x0x-api", f"{WS}/crates/x0x-api")
        api["dependencies"].append({"name": "x0x", "source": "registry+https://github.com/rust-lang/crates.io-index", "kind": None, "path": None})
        errors = CHECK.check_metadata(metadata(self.core, api))
        self.assertEqual(len(errors), 1)
        self.assertIn("x0x (registry)", errors[0])

    def test_nested_directory_under_crates_is_permissive(self):
        nested = package("x0x-nested-helper", f"{WS}/crates/sub/x0x-nested-helper", [("x0x", WS, None)])
        errors = CHECK.check_metadata(metadata(self.core, nested))
        self.assertEqual(len(errors), 1)
        self.assertIn("x0x-nested-helper reaches the core", errors[0])


class RealTreeTests(unittest.TestCase):
    def test_current_tree_passes(self):
        stderr = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(stderr):
            code = CHECK.main(["--root", str(ROOT)])
        self.assertEqual(code, 0, stderr.getvalue())

    def test_main_reports_planted_violation(self):
        tree = SyntheticTree(self)
        tree.write("src/cli/commands/new.rs", "use crate::server::X;\n")
        tree.write("meta.json", json.dumps(metadata(package("x0x", WS))))
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            code = CHECK.main(["--root", str(tree.root), "--metadata", str(tree.root / "meta.json")])
        self.assertEqual(code, 1)
        self.assertIn("src/cli/commands/new.rs:1: crate::server::X", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
