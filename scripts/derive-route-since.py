#!/usr/bin/env python3
"""Derive the earliest x0x release version (`since`) for every served HTTP route.

Scans release git tags `vX.Y.Z` from `v0.50.0` onward (excluding pre-release
tags such as `-rc.*`). At each tag, parses both the endpoint registry
(`crates/x0x-api/src/api/mod.rs` or historical `src/api/mod.rs`) and the Axum
router (`src/server/mod.rs` or historical `src/bin/x0xd.rs`).

Rule:
- A route already present at `v0.50.0` receives `"0.50.0"` (meaning `0.50.0`
  or earlier).
- A route first appearing at a later release tag `vX.Y.Z` receives `"X.Y.Z"`.
- A route absent from all release tags receives `"unreleased"` (when the
  workspace version in `Cargo.toml` matches the latest release tag) or the
  unreleased workspace version when `Cargo.toml` has already been bumped.

Modes:
  python3 scripts/derive-route-since.py            # print JSON map
  python3 scripts/derive-route-since.py --table    # print aligned table
  python3 scripts/derive-route-since.py --check    # verify crates/x0x-api/src/api/mod.rs
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

MIN_VERSION = (0, 50, 0)
TAG_RE = re.compile(r"^v(\d+)\.(\d+)\.(\d+)$")
METHOD_NEEDLES = (
    ("get(", "GET"),
    ("post(", "POST"),
    ("put(", "PUT"),
    ("patch(", "PATCH"),
    ("delete(", "DELETE"),
)


def repo_root() -> Path:
    out = subprocess.check_output(
        ["git", "rev-parse", "--show-toplevel"],
        text=True,
    ).strip()
    return Path(out)


def release_tags(root: Path) -> list[tuple[tuple[int, int, int], str]]:
    out = subprocess.check_output(
        ["git", "-C", str(root), "tag", "-l", "v*.*.*"],
        text=True,
    )
    tags: list[tuple[tuple[int, int, int], str]] = []
    for raw in out.splitlines():
        tag = raw.strip()
        m = TAG_RE.match(tag)
        if not m:
            continue
        ver = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
        if ver >= MIN_VERSION:
            tags.append((ver, tag))
    tags.sort()
    return tags


def git_show(root: Path, tag: str, relpath: str) -> str | None:
    proc = subprocess.run(
        ["git", "-C", str(root), "show", f"{tag}:{relpath}"],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.stdout if proc.returncode == 0 else None


def workspace_version(root: Path) -> str:
    cargo = (root / "Cargo.toml").read_text(encoding="utf-8")
    in_ws_pkg = False
    for line in cargo.splitlines():
        stripped = line.strip()
        if stripped.startswith("["):
            in_ws_pkg = stripped == "[workspace.package]"
            continue
        if in_ws_pkg:
            m = re.match(r'^version\s*=\s*"([^"]+)"', stripped)
            if m:
                return m.group(1)
    raise RuntimeError("could not find [workspace.package] version in Cargo.toml")


def extract_struct_blocks(src: str, struct_name: str) -> list[str]:
    blocks: list[str] = []
    needle = f"{struct_name} {{"
    i = 0
    n = len(src)
    while True:
        pos = src.find(needle, i)
        if pos == -1:
            break
        brace = src.find("{", pos + len(struct_name))
        if brace == -1:
            break
        depth = 1
        j = brace + 1
        while j < n and depth > 0:
            ch = src[j]
            if ch == '"':
                j += 1
                while j < n:
                    if src[j] == "\\":
                        j += 2
                    elif src[j] == '"':
                        j += 1
                        break
                    else:
                        j += 1
                continue
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            j += 1
        blocks.append(src[brace + 1 : j - 1])
        i = j
    return blocks


def parse_registry_routes(src: str) -> dict[tuple[str, str], str | None]:
    routes: dict[tuple[str, str], str | None] = {}
    for struct_name in ("EndpointDef", "NonRegistryRoute"):
        for body in extract_struct_blocks(src, struct_name):
            mm = re.search(r"\bmethod:\s*Method::(\w+)", body)
            pm = re.search(r'\bpath:\s*"([^"]+)"', body)
            if not (mm and pm):
                continue
            sm = re.search(r'\bsince:\s*"([^"]+)"', body)
            routes[(mm.group(1).upper(), pm.group(1))] = sm.group(1) if sm else None
    return routes


def parse_router_routes(src: str) -> set[tuple[str, str]]:
    flat = " ".join(src.split())
    routes: set[tuple[str, str]] = set()
    marker = ".route("
    i = 0
    n = len(flat)
    while True:
        pos = flat.find(marker, i)
        if pos == -1:
            break
        start = pos + len(marker)
        depth = 1
        j = start
        while j < n and depth > 0:
            ch = flat[j]
            if ch == '"':
                j += 1
                while j < n:
                    if flat[j] == "\\":
                        j += 2
                    elif flat[j] == '"':
                        j += 1
                        break
                    else:
                        j += 1
                continue
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            j += 1
        if j <= start:
            break
        inner = flat[start : j - 1].strip()
        i = j
        p1 = inner.find('"')
        if p1 == -1:
            continue
        p2 = inner.find('"', p1 + 1)
        if p2 == -1:
            continue
        path = inner[p1 + 1 : p2]
        methods_src = inner[p2 + 1 :]
        for needle, method in METHOD_NEEDLES:
            if needle in methods_src:
                routes.add((method, path))
    return routes


def derive_since(root: Path) -> tuple[dict[tuple[str, str], str], dict[tuple[str, str], str | None]]:
    tags = release_tags(root)
    if not tags:
        raise RuntimeError("no release tags >= v0.50.0 found (shallow checkout?)")

    latest_tag_ver = tags[-1][1].lstrip("v")
    ws_ver = workspace_version(root)
    fallback_since = "unreleased" if ws_ver == latest_tag_ver else ws_ver

    first_seen: dict[tuple[str, str], str] = {}
    for _ver, tag in tags:
        ver_str = tag.lstrip("v")
        reg = git_show(root, tag, "crates/x0x-api/src/api/mod.rs") or git_show(
            root, tag, "src/api/mod.rs"
        )
        rtr = git_show(root, tag, "src/server/mod.rs") or git_show(
            root, tag, "src/bin/x0xd.rs"
        )
        seen: set[tuple[str, str]] = set()
        if reg:
            seen.update(parse_registry_routes(reg).keys())
        if rtr:
            seen.update(parse_router_routes(rtr))
        for key in seen:
            first_seen.setdefault(key, ver_str)

    reg_src = (root / "crates/x0x-api/src/api/mod.rs").read_text(encoding="utf-8")
    current_committed = parse_registry_routes(reg_src)
    router_src = (root / "src/server/mod.rs").read_text(encoding="utf-8")
    current_routes = set(current_committed.keys()) | parse_router_routes(router_src)

    derived: dict[tuple[str, str], str] = {
        key: first_seen.get(key, fallback_since) for key in sorted(current_routes)
    }
    return derived, current_committed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--json", action="store_true", help="Emit JSON map (default)")
    mode.add_argument("--table", action="store_true", help="Emit aligned text table")
    mode.add_argument(
        "--check",
        action="store_true",
        help="Verify committed since values in crates/x0x-api/src/api/mod.rs",
    )
    args = parser.parse_args()

    root = repo_root()
    derived, committed = derive_since(root)

    if args.check:
        mismatches: list[str] = []
        for key, expected in sorted(derived.items()):
            actual = committed.get(key)
            if actual != expected:
                mismatches.append(
                    f"  {key[0]:6s} {key[1]}: committed={actual!r} expected={expected!r}"
                )
        if mismatches:
            sys.stderr.write(
                f"since metadata drift ({len(mismatches)} mismatch(es)):\n"
                + "\n".join(mismatches)
                + "\n"
            )
            return 1
        print(f"OK: all {len(derived)} routes match git tag history.")
        return 0

    if args.table:
        for (method, path), since in sorted(derived.items(), key=lambda kv: (kv[0][1], kv[0][0])):
            print(f"{since:10s}  {method:6s}  {path}")
        return 0

    payload = {f"{method} {path}": since for (method, path), since in derived.items()}
    print(json.dumps(payload, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
