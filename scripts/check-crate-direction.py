#!/usr/bin/env python3
"""Check the dependency direction for the planned crate split.

Mode A reads ``cargo metadata --no-deps``. A permissive crate must not reach
the core package through a normal, build or dev dependency, directly or
through other workspace members. The permissive set is every workspace
member under ``crates/`` and every member named in ``PERMISSIVE_NAMES``. The
core is the package at the workspace root, or a package named ``x0xd``.

Mode B scans the code that will leave the core: ``src/cli/**/*.rs`` and the
``src/bin/*.rs`` files that are not in ``CORE_BINS``. A ``crate::`` path
outside ``crate::cli``, or an ``x0x::`` path outside ``x0x::cli`` in a bin
file, must match a line in ``scripts/crate-direction-allowlist.txt``. An
allowlist line is ``<file> <path>``; it allows that path and every path
under it in that file. A line that matches nothing is stale and fails, so
the allowlist can only shrink.

``--write-allowlist`` regenerates the allowlist from the current tree.

This check reads local files and runs ``cargo metadata`` offline. It never
starts x0xd or contacts the network.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from bisect import bisect_right
from collections import deque
from pathlib import Path
from typing import Dict, Iterable, List, NamedTuple, Optional, Set, Tuple

ROOT = Path(__file__).resolve().parents[1]
ALLOWLIST = "scripts/crate-direction-allowlist.txt"
PERMISSIVE_NAMES = frozenset(
    {"x0x-api", "x0x-client", "x0x-cli", "x0x-identity", "x0x-release", "x0x-gui"}
)
CORE_NAMES = frozenset({"x0xd"})
REGISTRY_CORE_NAMES = frozenset({"x0xd", "x0x"})
PERMISSIVE_DIR = "crates"
CLI_DIR = "src/cli"
BIN_DIR = "src/bin"
CORE_BINS = frozenset({"x0xd.rs", "x0x-keygen.rs", "x0x-launcher.rs", "x0xd_forge_injector.rs"})
ALLOWED_PREFIXES = {"crate": ("crate::cli",), "x0x": ("x0x::cli",)}

IDENT = re.compile(r"r#[A-Za-z_][A-Za-z0-9_]*|[A-Za-z_][A-Za-z0-9_]*")
CRATE_ROOT = re.compile(r"(?<![\w$])crate\s*::")
X0X_ROOT = re.compile(r"(?<![\w])(?:::\s*)?x0x\s*::")
SUPER_ROOT = re.compile(r"(?<![\w$])super\s*::")
USE_CRATE_ALIAS = re.compile(r"(?<![\w$])use\s+crate\s+as\s+(?:r#)?([A-Za-z_][A-Za-z0-9_]*)")
USE_X0X_ALIAS = re.compile(
    r"(?<![\w$])(?:use\s+(?:::\s*)?|extern\s+crate\s+)x0x\s+as\s+(?:r#)?([A-Za-z_][A-Za-z0-9_]*)"
)
USE_SUPER_ALIAS = re.compile(r"(?<![\w$])use\s+super\s+as\s+(?:r#)?([A-Za-z_][A-Za-z0-9_]*)")
INLINE_MOD = re.compile(r"(?<![\w$])mod\s+(?:r#)?([A-Za-z_][A-Za-z0-9_]*)\s*\{")
STRING_PREFIX = re.compile(r"(?:br|r|b)(#*)\"")
CHAR_LITERAL = re.compile(r"'(?:\\u\{[0-9a-fA-F]+\}|\\x[0-9a-fA-F]{2}|\\.|[^\\'\n])'")
ALIAS = re.compile(r"as\s+(?:r#)?[A-Za-z_][A-Za-z0-9_]*")


class Finding(NamedTuple):
    file: str
    line: int
    path: str


class Violation(NamedTuple):
    file: str
    line: int
    path: str
    reason: str


def blank_non_code(text: str) -> str:
    out = list(text)
    n = len(text)
    i = 0

    def blank(start: int, end: int) -> None:
        for k in range(start, end):
            if out[k] != "\n":
                out[k] = " "

    while i < n:
        c = text[i]
        if text.startswith("//", i):
            end = text.find("\n", i)
            end = n if end < 0 else end
            blank(i, end)
            i = end
        elif text.startswith("/*", i):
            depth = 0
            j = i
            while j < n:
                if text.startswith("/*", j):
                    depth += 1
                    j += 2
                elif text.startswith("*/", j):
                    depth -= 1
                    j += 2
                    if depth == 0:
                        break
                else:
                    j += 1
            blank(i, j)
            i = j
        elif c in "rb" and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
            m = STRING_PREFIX.match(text, i)
            if m is None:
                i += 1
                continue
            if "r" in m.group(0):
                close = '"' + m.group(1)
                end = text.find(close, m.end())
                end = n if end < 0 else end + len(close)
            else:
                end = skip_quoted(text, m.end())
            blank(i, end)
            i = end
        elif c == '"':
            end = skip_quoted(text, i + 1)
            blank(i, end)
            i = end
        elif c == "'":
            m = CHAR_LITERAL.match(text, i)
            if m:
                blank(i, m.end())
                i = m.end()
            else:
                i += 1
        else:
            i += 1
    return "".join(out)


def skip_quoted(text: str, i: int) -> int:
    n = len(text)
    while i < n:
        if text[i] == "\\":
            i += 2
        elif text[i] == '"':
            return i + 1
        else:
            i += 1
    return n


class PathParser:
    def __init__(self, code: str):
        self.code = code
        self.n = len(code)

    def skip_ws(self, i: int) -> int:
        while i < self.n and self.code[i].isspace():
            i += 1
        return i

    def ident(self, i: int) -> Tuple[Optional[str], int]:
        m = IDENT.match(self.code, i)
        if not m:
            return None, i
        return m.group(0), m.end()

    def sep(self, i: int) -> Optional[int]:
        j = self.skip_ws(i)
        if self.code.startswith("::", j):
            return self.skip_ws(j + 2)
        return None

    def tree(self, prefix: List[str], i: int) -> Tuple[List[Tuple[str, int]], int]:
        segs = list(prefix)
        leaf_start = i
        while True:
            if self.code.startswith("{", i):
                return self.group(segs, i + 1)
            if self.code.startswith("*", i):
                return [("::".join(segs + ["*"]), leaf_start)], i + 1
            name, j = self.ident(i)
            if name is None:
                return [("::".join(segs), leaf_start)], i
            segs.append(name)
            leaf_start = i
            nxt = self.sep(j)
            if nxt is None or self.code.startswith("<", nxt):
                return [("::".join(segs), leaf_start)], self.skip_alias(j)
            i = nxt

    def skip_alias(self, i: int) -> int:
        j = self.skip_ws(i)
        m = ALIAS.match(self.code, j)
        return m.end() if m else i

    def group(self, segs: List[str], i: int) -> Tuple[List[Tuple[str, int]], int]:
        results: List[Tuple[str, int]] = []
        while True:
            i = self.skip_ws(i)
            if i >= self.n:
                return results, i
            if self.code[i] == "}":
                return results, i + 1
            if self.code[i] == ",":
                i += 1
                continue
            name, j = self.ident(i)
            if name == "self":
                results.append(("::".join(segs), i))
                i = self.skip_alias(j)
                continue
            before = i
            sub, i = self.tree(segs, i)
            results.extend(sub)
            if i == before:
                i += 1


def file_module_path(rel: str) -> Optional[List[str]]:
    if not rel.startswith("src/") or not rel.endswith(".rs"):
        return None
    if rel.startswith(BIN_DIR + "/"):
        return None
    parts = rel[4:-3].split("/")
    if parts and parts[-1] == "mod":
        parts.pop()
    return parts


def module_spans(code: str, base_mod: List[str]) -> Tuple[List[int], List[List[str]]]:
    offsets = [0]
    paths = [list(base_mod)]
    brace_depth = 0
    mod_stack: List[Tuple[int, str]] = []
    i = 0
    n = len(code)
    while i < n:
        c = code[i]
        if c == "m" and (i == 0 or not (code[i - 1].isalnum() or code[i - 1] == "_")):
            m = INLINE_MOD.match(code, i)
            if m:
                brace_depth += 1
                mod_stack.append((brace_depth, m.group(1)))
                offsets.append(m.end())
                paths.append(base_mod + [name for _, name in mod_stack])
                i = m.end()
                continue
        if c == "{":
            brace_depth += 1
        elif c == "}":
            if mod_stack and mod_stack[-1][0] == brace_depth:
                mod_stack.pop()
                offsets.append(i + 1)
                paths.append(base_mod + [name for _, name in mod_stack])
            brace_depth = max(0, brace_depth - 1)
        i += 1
    return offsets, paths


def mod_path_at(offsets: List[int], paths: List[List[str]], pos: int) -> List[str]:
    idx = bisect_right(offsets, pos) - 1
    return paths[max(0, idx)]


def scan_alias_uses(code: str, parser: PathParser, root: str, aliases: Set[str]) -> List[Tuple[str, int]]:
    out: List[Tuple[str, int]] = []
    for alias in sorted(aliases):
        if alias == "_":
            continue
        pat = re.compile(rf"(?<![\w$])(?:r#)?{re.escape(alias)}\s*::")
        for m in pat.finditer(code):
            if code[: m.start()].rstrip().endswith("::"):
                continue
            start = parser.skip_ws(m.end())
            for path, offset in parser.tree([root], start)[0]:
                out.append((path, code.count("\n", 0, offset) + 1))
    return out


def scan_text(text: str, root: str, mod_path: Optional[List[str]] = None) -> List[Tuple[str, int]]:
    code = blank_non_code(text)
    pattern = CRATE_ROOT if root == "crate" else X0X_ROOT
    parser = PathParser(code)
    out: List[Tuple[str, int]] = []
    for m in pattern.finditer(code):
        start = parser.skip_ws(m.end())
        for path, offset in parser.tree([root], start)[0]:
            out.append((path, code.count("\n", 0, offset) + 1))

    aliases: Set[str] = set()
    alias_pat = USE_CRATE_ALIAS if root == "crate" else USE_X0X_ALIAS
    for m in alias_pat.finditer(code):
        out.append((root, code.count("\n", 0, m.start()) + 1))
        aliases.add(m.group(1))

    if root == "crate" and mod_path is not None:
        offsets, paths = module_spans(code, mod_path)
        for m in SUPER_ROOT.finditer(code):
            if code[: m.start()].rstrip().endswith("::"):
                continue
            cur_mod = mod_path_at(offsets, paths, m.start())
            start = parser.skip_ws(m.end())
            for path, offset in parser.tree(["super"], start)[0]:
                segs = path.split("::")
                k = 0
                while k < len(segs) and segs[k] == "super":
                    k += 1
                tail = segs[k:]
                if k < len(cur_mod):
                    resolved = ["crate"] + cur_mod[: len(cur_mod) - k] + tail
                else:
                    resolved = ["crate"] + tail
                out.append(("::".join(resolved), code.count("\n", 0, offset) + 1))
        for m in USE_SUPER_ALIAS.finditer(code):
            cur_mod = mod_path_at(offsets, paths, m.start())
            if len(cur_mod) <= 1:
                out.append(("crate", code.count("\n", 0, m.start()) + 1))
                aliases.add(m.group(1))

    if aliases:
        out.extend(scan_alias_uses(code, parser, root, aliases))
    return out


def is_under(path: str, prefix: str) -> bool:
    return path == prefix or path.startswith(prefix + "::")


def scanned_files(root: Path) -> List[Tuple[Path, str]]:
    files: List[Tuple[Path, str]] = []
    cli = root / CLI_DIR
    if cli.is_dir():
        files.extend((p, "crate") for p in sorted(cli.rglob("*.rs")))
    bins = root / BIN_DIR
    if bins.is_dir():
        for p in sorted(bins.glob("*.rs")):
            if p.name not in CORE_BINS:
                files.append((p, "crate"))
                files.append((p, "x0x"))
    return files


def find_couplings(root: Path) -> List[Finding]:
    found: List[Finding] = []
    for path, kind in scanned_files(root):
        rel = path.relative_to(root).as_posix()
        text = path.read_text(encoding="utf-8")
        mod_path = file_module_path(rel) if kind == "crate" else None
        for p, line in scan_text(text, kind, mod_path=mod_path):
            if not any(is_under(p, a) for a in ALLOWED_PREFIXES[kind]):
                found.append(Finding(rel, line, p))
    return found


def parse_allowlist(text: str) -> List[Tuple[str, str, int]]:
    entries: List[Tuple[str, str, int]] = []
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) != 2:
            raise ValueError(f"{ALLOWLIST}:{number}: expected '<file> <path>', got {raw!r}")
        entries.append((parts[0], parts[1], number))
    return entries


def load_allowlist(root: Path) -> List[Tuple[str, str, int]]:
    path = root / ALLOWLIST
    if not path.exists():
        return []
    return parse_allowlist(path.read_text(encoding="utf-8"))


def check_sources(root: Path, allowlist: List[Tuple[str, str, int]]) -> List[Violation]:
    violations: List[Violation] = []
    used: Set[int] = set()
    for f in find_couplings(root):
        match = [n for file, prefix, n in allowlist if file == f.file and is_under(f.path, prefix)]
        if match:
            used.update(match)
        else:
            violations.append(Violation(f.file, f.line, f.path, "core path not in allowlist"))
    for file, prefix, n in allowlist:
        if n not in used:
            violations.append(Violation(ALLOWLIST, n, f"{file} {prefix}", "stale allowlist entry: remove it"))
    return violations


def render_allowlist(findings: Iterable[Finding]) -> str:
    pairs = sorted({(f.file, f.path) for f in findings})
    header = (
        "# Core paths that src/cli/** and the non-core src/bin/*.rs files still use.\n"
        "# Format: <file> <path>. The path and every path under it are allowed in that file.\n"
        "# This list only shrinks. Regenerate: python3 scripts/check-crate-direction.py --write-allowlist\n"
    )
    return header + "".join(f"{file} {path}\n" for file, path in pairs)


def workspace_graph(metadata: dict) -> Tuple[Dict[str, dict], Dict[str, List[Tuple[str, str]]]]:
    members = set(metadata.get("workspace_members", []))
    packages = {p["id"]: p for p in metadata.get("packages", []) if p["id"] in members}
    by_dir = {str(Path(p["manifest_path"]).parent): pid for pid, p in packages.items()}
    by_name = {p["name"]: pid for pid, p in packages.items()}
    edges: Dict[str, List[Tuple[str, str]]] = {}
    for pid, p in packages.items():
        out: List[Tuple[str, str]] = []
        for dep in p.get("dependencies", []):
            kind = dep.get("kind") or "normal"
            target = None
            if dep.get("path"):
                target = by_dir.get(str(Path(dep["path"])))
            if target is None and dep.get("source") is None and dep["name"] in by_name:
                target = by_name[dep["name"]]
            if target is None and dep["name"] in REGISTRY_CORE_NAMES:
                target = f"external:{dep['name']}"
            if target is not None:
                out.append((target, kind))
        edges[pid] = out
    return packages, edges


def classify(metadata: dict, packages: Dict[str, dict]) -> Tuple[Set[str], Set[str]]:
    root_dir = Path(metadata.get("workspace_root", ""))
    permissive_root = root_dir / PERMISSIVE_DIR
    core: Set[str] = set()
    permissive: Set[str] = set()
    for pid, p in packages.items():
        pdir = Path(p["manifest_path"]).parent
        if pdir == root_dir or p["name"] in CORE_NAMES:
            core.add(pid)
        elif p["name"] in PERMISSIVE_NAMES or permissive_root in pdir.parents:
            permissive.add(pid)
    return core, permissive


def check_metadata(metadata: dict) -> List[str]:
    packages, edges = workspace_graph(metadata)
    core, permissive = classify(metadata, packages)

    def label(pid: str) -> str:
        if pid.startswith("external:"):
            return pid.split(":", 1)[1] + " (registry)"
        return packages[pid]["name"]

    errors: List[str] = []
    for start in sorted(permissive, key=label):
        seen = {start}
        queue = deque([(start, [label(start)])])
        while queue:
            pid, trail = queue.popleft()
            for target, kind in edges.get(pid, []):
                step = trail + [f"-[{kind}]-> {label(target)}"]
                if target in core or target.startswith("external:"):
                    errors.append(f"{label(start)} reaches the core: {' '.join(step)}")
                    continue
                if target not in seen and target in packages:
                    seen.add(target)
                    queue.append((target, step))
    return errors


def cargo_metadata(root: Path) -> dict:
    out = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--no-deps", "--offline"],
        cwd=root,
        check=True,
        stdout=subprocess.PIPE,
        text=True,
    )
    return json.loads(out.stdout)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--metadata", type=Path, help="read cargo metadata JSON from this file")
    parser.add_argument("--write-allowlist", action="store_true")
    args = parser.parse_args(argv)
    root = args.root.resolve()

    if args.write_allowlist:
        text = render_allowlist(find_couplings(root))
        (root / ALLOWLIST).write_text(text, encoding="utf-8")
        print(f"wrote {ALLOWLIST}: {len(parse_allowlist(text))} entries")
        return 0

    if args.metadata:
        metadata = json.loads(args.metadata.read_text(encoding="utf-8"))
    else:
        metadata = cargo_metadata(root)
    crate_errors = check_metadata(metadata)
    try:
        allowlist = load_allowlist(root)
    except ValueError as exc:
        print(f"crate direction: FAIL\n  {exc}", file=sys.stderr)
        return 1
    source_errors = check_sources(root, allowlist)

    if not crate_errors and not source_errors:
        print(f"crate direction: OK ({len(allowlist)} allowlisted core paths)")
        return 0
    print("crate direction: FAIL", file=sys.stderr)
    for e in crate_errors:
        print(f"  {e}", file=sys.stderr)
    for v in source_errors:
        print(f"  {v.file}:{v.line}: {v.path}: {v.reason}", file=sys.stderr)
    if source_errors:
        print(
            "  New CLI code must not use core paths (crate split plan, section 7).",
            file=sys.stderr,
        )
    return 1


if __name__ == "__main__":
    sys.exit(main())
