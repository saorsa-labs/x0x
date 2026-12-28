#!/usr/bin/env python3
"""Keep MCP listing files in sync with mcp_tools.json and Cargo.toml.

Usage:
  python3 scripts/ci/sync-mcp-listing.py [--check]
  python3 scripts/ci/sync-mcp-listing.py --write
  python3 scripts/ci/sync-mcp-listing.py --build OUT.mcpb [--tag vX.Y.Z]
  python3 scripts/ci/sync-mcp-listing.py --self-test
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import re
import shutil
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]

CARGO_REL = Path("Cargo.toml")
TOOLS_REL = Path("src/cli/commands/mcp_tools.json")
MANIFEST_REL = Path("mcp/bundle/manifest.json")
LAUNCHER_REL = Path("mcp/bundle/server/x0x-mcp")
BUNDLE_README_REL = Path("mcp/bundle/README.md")
MCP_README_REL = Path("mcp/README.md")
ICON_REL = Path("mcp/bundle/icon.png")
SERVER_JSON_REL = Path("server.json")
DOC_REL = Path("docs/mcp.md")
LICENSE_RELS = (Path("LICENSE-APACHE"), Path("LICENSE-MIT"))

REPO_URL = "https://github.com/saorsa-labs/x0x"
WEBSITE_URL = "https://saorsalabs.com"
REGISTRY_NAME = "io.github.saorsa-labs/x0x"
BUNDLE_ASSET = "x0x.mcpb"
TAG_PLACEHOLDER = "@X0X_TAG@"

BEGIN_MARKER = "<!-- BEGIN GENERATED: mcp-tools -->"
END_MARKER = "<!-- END GENERATED: mcp-tools -->"

SERVER_NAME_RE = re.compile(r"^[a-zA-Z0-9.-]+/[a-zA-Z0-9._-]+$")
SHA256_RE = re.compile(r"^[a-f0-9]{64}$")
SERVER_DESCRIPTION_MAX = 100
SERVER_TITLE_MAX = 100

HINTS = (
    ("readOnlyHint", "Read-only"),
    ("destructiveHint", "Can destroy data"),
    ("idempotentHint", "Safe to repeat"),
    ("openWorldHint", "Reaches other computers"),
)


class SyncError(Exception):
    """Raised when an input file cannot be parsed or is malformed."""


def workspace_version(root: Path) -> str:
    text = (root / CARGO_REL).read_text(encoding="utf-8")
    section = re.search(r"(?ms)^\[workspace\.package\]\n(.*?)(?=^\[|\Z)", text)
    if not section:
        raise SyncError("Cargo.toml: missing [workspace.package] section")
    version = re.search(r'(?m)^version = "([^"\n]+)"', section.group(1))
    if not version:
        raise SyncError("Cargo.toml: missing version in [workspace.package]")
    return version.group(1)


def load_tools(root: Path) -> list[dict[str, Any]]:
    tools = json.loads((root / TOOLS_REL).read_text(encoding="utf-8"))
    if not isinstance(tools, list) or not tools:
        raise SyncError(f"{TOOLS_REL}: expected a non-empty JSON array")
    for tool in tools:
        if not isinstance(tool, dict):
            raise SyncError(f"{TOOLS_REL}: each tool must be a JSON object")
        for key in ("name", "title", "description", "inputSchema", "annotations"):
            if key not in tool:
                raise SyncError(f"{TOOLS_REL}: tool {tool.get('name')!r} missing {key!r}")
    return tools


def first_sentence(text: str) -> str:
    end = text.find(". ")
    return text if end < 0 else text[: end + 1]


def bundle_url(version: str) -> str:
    return f"{REPO_URL}/releases/download/v{version}/{BUNDLE_ASSET}"


def doc_url(version: str, doc_rel: Path) -> str:
    return f"{REPO_URL}/blob/v{version}/{doc_rel.as_posix()}"


def dump_json(value: Any) -> str:
    return json.dumps(value, indent=2, ensure_ascii=False) + "\n"


def render_manifest(
    text: str,
    version: str,
    tools: list[dict[str, Any]],
    documentation_rel: Path,
    has_icon: bool = False,
) -> str:
    manifest = json.loads(text)
    if not isinstance(manifest, dict):
        raise SyncError(f"{MANIFEST_REL}: expected a JSON object")
    manifest["version"] = version
    manifest["documentation"] = doc_url(version, documentation_rel)
    manifest["tools"] = [
        {"name": tool["name"], "description": first_sentence(tool["description"])}
        for tool in tools
    ]
    if has_icon:
        manifest["icon"] = "icon.png"
    else:
        manifest.pop("icon", None)
    return dump_json(manifest)


def render_server_json(text: str, version: str, sha256: str) -> str:
    server = json.loads(text)
    if not isinstance(server, dict):
        raise SyncError(f"{SERVER_JSON_REL}: expected a JSON object")
    server["version"] = version
    packages = server.get("packages")
    if not isinstance(packages, list) or len(packages) != 1:
        raise SyncError(f"{SERVER_JSON_REL}: expected exactly one package")
    package = packages[0]
    if not isinstance(package, dict):
        raise SyncError(f"{SERVER_JSON_REL}: package entry must be a JSON object")
    package["identifier"] = bundle_url(version)
    package["version"] = version
    package["fileSha256"] = sha256
    return dump_json(server)


def render_tool_reference(tools: list[dict[str, Any]]) -> str:
    lines: list[str] = []
    for tool in tools:
        schema = tool["inputSchema"]
        properties = schema.get("properties", {})
        required = set(schema.get("required", []))
        lines.append(f"### `{tool['name']}`: {tool['title']}")
        lines.append("")
        lines.append(tool["description"])
        lines.append("")
        if properties:
            lines.append("| Parameter | Type | Required | Description |")
            lines.append("|---|---|---|---|")
            for name, spec in properties.items():
                kind = spec.get("type", "")
                if "enum" in spec:
                    kind += ": " + ", ".join(f"`{value}`" for value in spec["enum"])
                if kind == "array":
                    kind = f"array of {spec.get('items', {}).get('type', 'value')}"
                bounds = []
                if "minimum" in spec:
                    bounds.append(f"min {spec['minimum']}")
                if "maximum" in spec:
                    bounds.append(f"max {spec['maximum']}")
                if "maxItems" in spec:
                    bounds.append(f"at most {spec['maxItems']} items")
                if bounds:
                    kind += " (" + ", ".join(bounds) + ")"
                need = "yes" if name in required else "no"
                description = spec.get("description", "").replace("|", "\\|")
                lines.append(f"| `{name}` | {kind} | {need} | {description} |")
        else:
            lines.append("No parameters.")
        lines.append("")
        hints = tool["annotations"]
        rendered = [f"{label}: {'yes' if hints[key] else 'no'}" for key, label in HINTS]
        lines.append("Hints for the client. " + ". ".join(rendered) + ".")
        lines.append("")
    return "\n".join(lines).rstrip("\n") + "\n"


def maybe_render_doc(root: Path, tools: list[dict[str, Any]]) -> str | None:
    doc_path = root / DOC_REL
    if not doc_path.is_file():
        return None
    doc_text = doc_path.read_text(encoding="utf-8")
    begin = doc_text.find(BEGIN_MARKER)
    end = doc_text.find(END_MARKER)
    if begin < 0 and end < 0:
        return None
    if begin < 0 or end < 0 or end < begin:
        raise SyncError(f"{DOC_REL}: generated block markers are missing or out of order")
    head = doc_text[: begin + len(BEGIN_MARKER)]
    block = render_tool_reference(tools)
    return f"{head}\n\n{block}\n{doc_text[end:]}"


def stamped_launcher(root: Path, version: str) -> bytes:
    text = (root / LAUNCHER_REL).read_text(encoding="utf-8")
    count = text.count(TAG_PLACEHOLDER)
    if count != 1:
        raise SyncError(
            f"{LAUNCHER_REL}: expected exactly 1 {TAG_PLACEHOLDER}, found {count}"
        )
    return text.replace(TAG_PLACEHOLDER, f"v{version}").encode("utf-8")


def bundle_entries(root: Path, version: str, manifest_text: str) -> list[tuple[str, bytes, int]]:
    entries = [
        ("manifest.json", manifest_text.encode("utf-8"), 0o644),
        ("server/x0x-mcp", stamped_launcher(root, version), 0o755),
        ("README.md", (root / BUNDLE_README_REL).read_bytes(), 0o644),
    ]
    for rel in LICENSE_RELS:
        entries.append((rel.name, (root / rel).read_bytes(), 0o644))
    if (root / ICON_REL).is_file():
        entries.append(("icon.png", (root / ICON_REL).read_bytes(), 0o644))
    return sorted(entries)


def build_bundle(entries: list[tuple[str, bytes, int]]) -> bytes:
    # Stored entries avoid zlib output variance across platforms.
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_STORED) as archive:
        for name, data, mode in entries:
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_STORED
            info.create_system = 3
            info.create_version = 20
            info.extract_version = 20
            info.external_attr = (0o100000 | mode) << 16
            archive.writestr(info, data)
    return buffer.getvalue()


def expected_files(root: Path) -> tuple[dict[Path, str], bytes]:
    version = workspace_version(root)
    tools = load_tools(root)
    documentation_rel = DOC_REL if (root / DOC_REL).is_file() else MCP_README_REL
    manifest = render_manifest(
        (root / MANIFEST_REL).read_text(encoding="utf-8"),
        version,
        tools,
        documentation_rel,
        has_icon=(root / ICON_REL).is_file(),
    )
    bundle = build_bundle(bundle_entries(root, version, manifest))
    server = render_server_json(
        (root / SERVER_JSON_REL).read_text(encoding="utf-8"),
        version,
        hashlib.sha256(bundle).hexdigest(),
    )
    expected: dict[Path, str] = {MANIFEST_REL: manifest, SERVER_JSON_REL: server}
    doc = maybe_render_doc(root, tools)
    if doc is not None:
        expected[DOC_REL] = doc
    return expected, bundle


def check_server_json(text: str) -> list[str]:
    problems: list[str] = []
    try:
        server = json.loads(text)
    except json.JSONDecodeError as err:
        return [f"{SERVER_JSON_REL}: invalid JSON: {err}"]
    if not isinstance(server, dict):
        return [f"{SERVER_JSON_REL}: expected a JSON object"]
    name = server.get("name", "")
    if not isinstance(name, str) or not SERVER_NAME_RE.match(name) or not 3 <= len(name) <= 200:
        problems.append(f"{SERVER_JSON_REL}: name {name!r} is not a valid registry name")
    elif name != REGISTRY_NAME:
        problems.append(f"{SERVER_JSON_REL}: name must be {REGISTRY_NAME!r}, got {name!r}")
    description = server.get("description", "")
    if not isinstance(description, str) or not 1 <= len(description) <= SERVER_DESCRIPTION_MAX:
        desc_len = len(description) if isinstance(description, str) else type(description).__name__
        problems.append(
            f"{SERVER_JSON_REL}: description has {desc_len} characters; "
            f"allowed range is 1..{SERVER_DESCRIPTION_MAX}"
        )
    title = server.get("title")
    if title is not None and (not isinstance(title, str) or not 1 <= len(title) <= SERVER_TITLE_MAX):
        problems.append(f"{SERVER_JSON_REL}: title must be 1..{SERVER_TITLE_MAX} characters")
    if server.get("websiteUrl") != WEBSITE_URL:
        problems.append(f"{SERVER_JSON_REL}: websiteUrl must be {WEBSITE_URL!r}")
    repo = server.get("repository")
    if not isinstance(repo, dict) or repo.get("url") != REPO_URL:
        problems.append(f"{SERVER_JSON_REL}: repository.url must be {REPO_URL!r}")
    packages = server.get("packages")
    if not isinstance(packages, list) or len(packages) != 1:
        problems.append(f"{SERVER_JSON_REL}: expected exactly one package")
        return problems
    package = packages[0]
    if not isinstance(package, dict):
        problems.append(f"{SERVER_JSON_REL}: package entry must be a JSON object")
        return problems
    if package.get("registryType") != "mcpb":
        problems.append(f"{SERVER_JSON_REL}: package registryType must be 'mcpb'")
    if package.get("transport") != {"type": "stdio"}:
        problems.append(f"{SERVER_JSON_REL}: package transport must be stdio")
    identifier = package.get("identifier", "")
    if not isinstance(identifier, str) or "mcp" not in identifier or not identifier.startswith("https://github.com/"):
        problems.append(
            f"{SERVER_JSON_REL}: package identifier must be a GitHub release URL containing 'mcp'"
        )
    file_sha = package.get("fileSha256", "")
    if not isinstance(file_sha, str) or not SHA256_RE.match(file_sha):
        problems.append(f"{SERVER_JSON_REL}: fileSha256 must be 64 lowercase hex characters")
    return problems


def check_sync(root: Path) -> list[str]:
    try:
        expected, _bundle = expected_files(root)
        problems: list[str] = []
        for rel, wanted in expected.items():
            if (root / rel).read_text(encoding="utf-8") != wanted:
                problems.append(
                    f"{rel}: out of sync with {TOOLS_REL} or Cargo.toml version; "
                    "run `python3 scripts/ci/sync-mcp-listing.py --write`"
                )
        problems.extend(check_server_json((root / SERVER_JSON_REL).read_text(encoding="utf-8")))
        return problems
    except (SyncError, OSError, json.JSONDecodeError) as err:
        return [str(err)]


def write_sync(root: Path) -> None:
    expected, _bundle = expected_files(root)
    for rel, wanted in expected.items():
        (root / rel).write_text(wanted, encoding="utf-8")


def build(root: Path, out: Path, tag: str | None) -> int:
    problems = check_sync(root)
    try:
        version = workspace_version(root)
        if tag is not None and tag != f"v{version}":
            problems.append(f"tag {tag} does not match Cargo.toml version {version}")
    except (SyncError, OSError) as err:
        msg = str(err)
        if msg not in problems:
            problems.append(msg)
    if problems:
        for problem in problems:
            print(f"ERROR: {problem}", file=sys.stderr)
        return 1
    try:
        _expected, bundle = expected_files(root)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(bundle)
    except (SyncError, OSError, json.JSONDecodeError) as err:
        print(f"ERROR: {err}", file=sys.stderr)
        return 1
    print(f"{hashlib.sha256(bundle).hexdigest()}  {out.name}")
    return 0


def _copy_inputs(src_root: Path, dst_root: Path) -> None:
    rels = [
        CARGO_REL,
        TOOLS_REL,
        MANIFEST_REL,
        LAUNCHER_REL,
        BUNDLE_README_REL,
        SERVER_JSON_REL,
        *LICENSE_RELS,
    ]
    if (src_root / ICON_REL).is_file():
        rels.append(ICON_REL)
    if (src_root / DOC_REL).is_file():
        rels.append(DOC_REL)
    for rel in rels:
        (dst_root / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src_root / rel, dst_root / rel)


def self_test() -> int:
    failures: list[str] = []

    def expect(name: str, condition: bool) -> None:
        if not condition:
            failures.append(name)

    def expect_fail(name: str, root: Path, needle: str) -> None:
        problems = check_sync(root)
        if not any(needle in problem for problem in problems):
            failures.append(f"{name}: expected {needle!r}, got {problems}")

    fixture = [("a.txt", b"alpha\n", 0o644), ("bin/run", b"#!/bin/sh\n", 0o755)]
    bundle_a = build_bundle(fixture)
    bundle_b = build_bundle(fixture)
    expect("bundle bytes are deterministic across runs", bundle_a == bundle_b)
    with zipfile.ZipFile(io.BytesIO(bundle_a)) as archive:
        expect("launcher keeps 0755 mode", archive.getinfo("bin/run").external_attr >> 16 == 0o100755)
        expect("entries use fixed timestamp", all(i.date_time == (1980, 1, 1, 0, 0, 0) for i in archive.infolist()))
        expect("entries are stored, not deflated", all(i.compress_type == zipfile.ZIP_STORED for i in archive.infolist()))

    expect("first_sentence splits on '. '", first_sentence("One. Two. Three.") == "One.")
    expect("first_sentence keeps single sentence", first_sentence("Only one.") == "Only one.")

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        _copy_inputs(ROOT, root)
        expect(f"repo copy passes check_sync: {check_sync(root)}", check_sync(root) == [])

        def edit(rel: Path, old: str, new: str) -> None:
            text = (root / rel).read_text(encoding="utf-8")
            if old not in text:
                failures.append(f"fixture text {old!r} not in {rel}")
            (root / rel).write_text(text.replace(old, new, 1), encoding="utf-8")

        version = workspace_version(root)
        edit(CARGO_REL, f'[workspace.package]\nversion = "{version}"', '[workspace.package]\nversion = "9.9.9"')
        expect_fail("version bump without --write fails", root, "out of sync")
        write_sync(root)
        expect(f"--write repairs version bump: {check_sync(root)}", check_sync(root) == [])
        server = json.loads((root / SERVER_JSON_REL).read_text(encoding="utf-8"))
        expect("server.json carries new version", server["version"] == "9.9.9")
        expect(
            "server.json names new release asset",
            server["packages"][0]["identifier"] == f"{REPO_URL}/releases/download/v9.9.9/{BUNDLE_ASSET}",
        )
        _expected, bundle = expected_files(root)
        expect(
            "server.json carries bundle SHA-256",
            server["packages"][0]["fileSha256"] == hashlib.sha256(bundle).hexdigest(),
        )
        with zipfile.ZipFile(io.BytesIO(bundle)) as archive:
            launcher = archive.read("server/x0x-mcp").decode("utf-8")
            manifest = json.loads(archive.read("manifest.json"))
        expect("launcher in bundle carries release tag", "/blob/v9.9.9/docs/install.md" in launcher)
        expect("launcher in bundle has no placeholder", TAG_PLACEHOLDER not in launcher)
        expect("manifest in bundle carries new version", manifest["version"] == "9.9.9")
        tools = load_tools(root)
        expect(
            "manifest lists exact served tools",
            [t["name"] for t in manifest["tools"]] == [t["name"] for t in tools],
        )

        edit(TOOLS_REL, '"name": "x0x_who"', '"name": "x0x_whoami"')
        expect_fail("renamed tool without --write fails", root, "out of sync")
        write_sync(root)
        manifest_after = json.loads((root / MANIFEST_REL).read_text(encoding="utf-8"))
        expect("manifest updates renamed tool", manifest_after["tools"][0]["name"] == "x0x_whoami")
        expect("sync passes after tool rename write", check_sync(root) == [])

        doc_path = root / DOC_REL
        doc_path.parent.mkdir(parents=True, exist_ok=True)
        doc_path.write_text("# MCP\n\nNo markers here.\n", encoding="utf-8")
        write_sync(root)
        expect("optional doc without markers is skipped cleanly", check_sync(root) == [])

        doc_path.write_text(f"# MCP\n\n{BEGIN_MARKER}\nold\n{END_MARKER}\n", encoding="utf-8")
        expect_fail("doc with stale generated block fails", root, "out of sync")
        write_sync(root)
        doc_text = doc_path.read_text(encoding="utf-8")
        expect("optional doc with markers is populated", "### `x0x_whoami`" in doc_text)
        expect("optional doc sync passes after --write", check_sync(root) == [])
        manifest_with_doc = json.loads((root / MANIFEST_REL).read_text(encoding="utf-8"))
        expect(
            "manifest documentation points to docs/mcp.md when present",
            manifest_with_doc["documentation"].endswith("/docs/mcp.md"),
        )

        doc_path.write_text(f"# MCP\n\n{BEGIN_MARKER}\n", encoding="utf-8")
        expect_fail("doc with missing end marker fails", root, "markers are missing")
        doc_path.unlink()
        write_sync(root)

        edit(LAUNCHER_REL, TAG_PLACEHOLDER, "v0.0.0")
        expect_fail("launcher missing tag placeholder fails", root, "expected exactly 1")
        edit(LAUNCHER_REL, "v0.0.0", TAG_PLACEHOLDER)

        orig_server_text = (root / SERVER_JSON_REL).read_text(encoding="utf-8")
        server = json.loads(orig_server_text)
        server["description"] = "x" * (SERVER_DESCRIPTION_MAX + 1)
        (root / SERVER_JSON_REL).write_text(dump_json(server), encoding="utf-8")
        expect_fail("overlong description fails", root, "description has 101 characters")
        server["description"] = "ok"
        server["name"] = "no-slash"
        (root / SERVER_JSON_REL).write_text(dump_json(server), encoding="utf-8")
        expect_fail("invalid registry name fails", root, "not a valid registry name")

        (root / SERVER_JSON_REL).write_text(orig_server_text, encoding="utf-8")
        write_sync(root)
        out_bundle = root / "dist" / "x0x.mcpb"

        def run_build(tag: str | None) -> tuple[int, str, str]:
            stdout_buf = io.StringIO()
            stderr_buf = io.StringIO()
            with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
                rc = build(root, out_bundle, tag)
            return rc, stdout_buf.getvalue(), stderr_buf.getvalue()

        rc_mismatch, _out, err_mismatch = run_build("v0.0.0")
        expect("build rejects mismatched tag", rc_mismatch == 1 and "ERROR:" in err_mismatch)
        rc_ok, _out, err_ok = run_build("v9.9.9")
        expect("build succeeds with matching tag", rc_ok == 0 and err_ok == "")
        expect("built bundle file exists", out_bundle.is_file())

        icon_path = root / ICON_REL
        had_icon = icon_path.is_file()
        orig_icon_bytes = icon_path.read_bytes() if had_icon else None
        icon_path.write_bytes(b"\x89PNG\r\n\x1a\n")
        write_sync(root)
        manifest_with_icon = json.loads((root / MANIFEST_REL).read_text(encoding="utf-8"))
        expect("manifest sets icon when icon.png exists", manifest_with_icon.get("icon") == "icon.png")
        expect("sync passes with icon.png", check_sync(root) == [])
        rc_icon, _out, err_icon = run_build("v9.9.9")
        expect("build succeeds with icon.png", rc_icon == 0 and err_icon == "")
        with zipfile.ZipFile(out_bundle) as archive:
            expect("bundle includes icon.png when present", "icon.png" in archive.namelist())
        icon_path.unlink()
        write_sync(root)
        manifest_no_icon = json.loads((root / MANIFEST_REL).read_text(encoding="utf-8"))
        expect("manifest drops icon when icon.png is absent", "icon" not in manifest_no_icon)
        expect("sync passes without icon.png", check_sync(root) == [])
        rc_no_icon, _out, err_no_icon = run_build("v9.9.9")
        expect("build succeeds without icon.png", rc_no_icon == 0 and err_no_icon == "")
        with zipfile.ZipFile(out_bundle) as archive:
            expect("bundle omits icon.png when absent", "icon.png" not in archive.namelist())
        if had_icon and orig_icon_bytes is not None:
            icon_path.write_bytes(orig_icon_bytes)
            write_sync(root)

        (root / SERVER_JSON_REL).write_text("{bad json", encoding="utf-8")
        expect_fail("invalid server.json reports error", root, "Expecting")
        rc_bad_json, _out, err_bad_json = run_build(None)
        expect("build fails cleanly on invalid server.json", rc_bad_json == 1 and "ERROR:" in err_bad_json)

        (root / SERVER_JSON_REL).write_text("[]", encoding="utf-8")
        expect_fail("non-object server.json reports error", root, "expected a JSON object")
        rc_non_obj, _out, err_non_obj = run_build(None)
        expect("build fails cleanly on non-object server.json", rc_non_obj == 1 and "ERROR:" in err_non_obj)

        (root / SERVER_JSON_REL).unlink()
        expect_fail("missing server.json reports error", root, "server.json")
        rc_missing_srv, _out, err_missing_srv = run_build(None)
        expect("build fails cleanly on missing server.json", rc_missing_srv == 1 and "ERROR:" in err_missing_srv)

        (root / CARGO_REL).write_text("[package]\nname = \"x0x\"\n", encoding="utf-8")
        expect_fail("missing workspace.package reports error", root, "missing [workspace.package]")
        rc_bad_cargo, _out, err_bad_cargo = run_build("v9.9.9")
        expect("build fails cleanly on missing workspace.package", rc_bad_cargo == 1 and "ERROR:" in err_bad_cargo)

    for bad_argv in (
        ["--tag", "v9.9.9"],
        ["--check", "--tag", "v9.9.9"],
        ["--write", "--tag", "v9.9.9"],
        ["--self-test", "--tag", "v9.9.9"],
    ):
        err_buf = io.StringIO()
        code: int | str | None = None
        with contextlib.redirect_stderr(err_buf):
            try:
                code = main(bad_argv)
            except SystemExit as exc:
                code = exc.code
        expect(
            f"{bad_argv} rejected with exit 2",
            code == 2 and "--tag" in err_buf.getvalue(),
        )

    if failures:
        for failure in failures:
            print(f"FAIL: {failure}")
        return 1
    print("sync-mcp-listing self-test: PASS")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--check", action="store_true", help="verify listing files are in sync (default)"
    )
    mode.add_argument(
        "--write", action="store_true", help="rewrite derived fields and optional doc block"
    )
    mode.add_argument(
        "--build", metavar="OUT", help="check, write MCPB bundle to OUT, and print SHA-256"
    )
    mode.add_argument(
        "--self-test", action="store_true", help="run fixture tests in a temp directory"
    )
    parser.add_argument(
        "--tag", help="with --build: fail unless tag matches Cargo.toml version"
    )
    args = parser.parse_args(argv)
    if args.tag is not None and not args.build:
        parser.error("--tag requires --build")

    if args.self_test:
        return self_test()
    if args.build:
        return build(ROOT, Path(args.build), args.tag)
    if args.write:
        try:
            write_sync(ROOT)
        except (SyncError, OSError, json.JSONDecodeError) as err:
            print(f"ERROR: {err}", file=sys.stderr)
            return 1
        print("MCP listing files written.")
        return 0
    problems = check_sync(ROOT)
    if problems:
        for problem in problems:
            print(f"ERROR: {problem}", file=sys.stderr)
        return 1
    try:
        version = workspace_version(ROOT)
    except (SyncError, OSError) as err:
        print(f"ERROR: {err}", file=sys.stderr)
        return 1
    print(f"MCP listing files are in sync (x0x {version}).")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
