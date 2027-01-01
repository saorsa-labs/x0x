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
METHOD_PATTERNS = tuple(
    (re.compile(rf"(?<![A-Za-z0-9_]){name}\s*\("), method)
    for name, method in (
        ("get", "GET"),
        ("post", "POST"),
        ("put", "PUT"),
        ("patch", "PATCH"),
        ("delete", "DELETE"),
    )
)
_LEX_RE = re.compile(r'//|/\*|"|\'|(?<![A-Za-z0-9_])(?:[bc])?r(#*)"')
_CHAR_LIT_RE = re.compile(
    r"'(?:\\(?:[nrt\\0'\"]|x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]{1,6}\})|[^'\\\n\r])'"
)
_RAW_STR_AT_RE = re.compile(r'(?:[bc])?r(#*)"')


def repo_root() -> Path:
    out = subprocess.check_output(
        ["git", "rev-parse", "--show-toplevel"],
        text=True,
        encoding="utf-8",
    ).strip()
    return Path(out)


def release_tags(root: Path) -> list[tuple[tuple[int, int, int], str]]:
    out = subprocess.check_output(
        ["git", "-C", str(root), "tag", "-l", "v*.*.*"],
        text=True,
        encoding="utf-8",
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
        encoding="utf-8",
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


def _scan_normal_string(src: str, quote_pos: int) -> int:
    n = len(src)
    j = quote_pos + 1
    while j < n:
        ch = src[j]
        if ch == "\\":
            j += 2
        elif ch == '"':
            return j + 1
        else:
            j += 1
    return n


def _strip_comments_and_mask_literals(src: str) -> tuple[str, str]:
    """Strip Rust `//` and nested `/* */` comments, returning `(cleaned, masked)`.

    `cleaned` preserves string/raw-string/char literals verbatim. `masked` has
    the exact same length as `cleaned` with every string/raw-string/char literal
    replaced by spaces so delimiter matching and token searches never trigger
    inside literals or comments.
    """
    cleaned: list[str] = []
    masked: list[str] = []
    n = len(src)
    i = 0
    while i < n:
        m = _LEX_RE.search(src, i)
        if m is None:
            chunk = src[i:]
            cleaned.append(chunk)
            masked.append(chunk)
            break
        pos = m.start()
        if pos > i:
            chunk = src[i:pos]
            cleaned.append(chunk)
            masked.append(chunk)
        tok = m.group(0)
        if tok == "//":
            nl = src.find("\n", pos + 2)
            if nl == -1:
                break
            i = nl
        elif tok == "/*":
            depth = 1
            j = pos + 2
            while j < n and depth > 0:
                if src.startswith("/*", j):
                    depth += 1
                    j += 2
                elif src.startswith("*/", j):
                    depth -= 1
                    j += 2
                else:
                    j += 1
            cleaned.append(" ")
            masked.append(" ")
            i = j
        elif tok == "'":
            cm = _CHAR_LIT_RE.match(src, pos)
            if cm is not None:
                lit = src[pos : cm.end()]
                cleaned.append(lit)
                masked.append(" " * len(lit))
                i = cm.end()
            else:
                cleaned.append("'")
                masked.append("'")
                i = pos + 1
        elif tok == '"':
            end = _scan_normal_string(src, pos)
            lit = src[pos:end]
            cleaned.append(lit)
            masked.append(" " * len(lit))
            i = end
        else:
            closing = '"' + m.group(1)
            end_pos = src.find(closing, m.end())
            end = n if end_pos == -1 else end_pos + len(closing)
            lit = src[pos:end]
            cleaned.append(lit)
            masked.append(" " * len(lit))
            i = end
    return "".join(cleaned), "".join(masked)


def _extract_leading_string_literal(src: str, start: int, end: int) -> tuple[str, int] | None:
    i = start
    while i < end and src[i].isspace():
        i += 1
    if i >= end:
        return None
    if src[i] == '"':
        lit_end = _scan_normal_string(src, i)
        if lit_end > end or lit_end < i + 2 or src[lit_end - 1] != '"':
            return None
        return src[i + 1 : lit_end - 1], lit_end
    rm = _RAW_STR_AT_RE.match(src, i)
    if rm is not None and rm.end() <= end:
        closing = '"' + rm.group(1)
        close_pos = src.find(closing, rm.end(), end)
        if close_pos == -1:
            return None
        return src[rm.end() : close_pos], close_pos + len(closing)
    return None


def extract_struct_blocks(src: str, struct_name: str) -> list[str]:
    cleaned, masked = _strip_comments_and_mask_literals(src)
    blocks: list[str] = []
    pat = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(struct_name)}\s*\{{")
    i = 0
    n = len(masked)
    while i < n:
        m = pat.search(masked, i)
        if m is None:
            break
        brace = m.end() - 1
        depth = 1
        j = brace + 1
        while j < n and depth > 0:
            ch = masked[j]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            j += 1
        if depth != 0 or j <= brace + 1:
            i = max(j, brace + 1)
            continue
        blocks.append(cleaned[brace + 1 : j - 1])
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
    cleaned, masked = _strip_comments_and_mask_literals(src)
    routes: set[tuple[str, str]] = set()
    marker = ".route("
    i = 0
    n = len(masked)
    while i < n:
        pos = masked.find(marker, i)
        if pos == -1:
            break
        start = pos + len(marker)
        depth = 1
        j = start
        while j < n and depth > 0:
            ch = masked[j]
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            j += 1
        if depth != 0 or j <= start:
            i = max(j, start + 1)
            continue
        end = j - 1
        i = j
        extracted = _extract_leading_string_literal(cleaned, start, end)
        if extracted is None:
            continue
        path, after_path = extracted
        methods_masked = masked[after_path:end]
        for pattern, method in METHOD_PATTERNS:
            if pattern.search(methods_masked):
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
