#!/usr/bin/env python3
"""Tests for check-windows-pe-imports.py and the Windows static CRT config (#2665)."""
from __future__ import annotations

import importlib.util
import io
import struct
import tempfile
import tomllib
import unittest
from contextlib import redirect_stdout
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent

spec = importlib.util.spec_from_file_location(
    "check_windows_pe_imports", HERE / "check-windows-pe-imports.py"
)
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)


def build_pe(imports: list[str], delay: list[str] | None = None, plus: bool = True) -> bytes:
    """Build a minimal PE32+ (or PE32) image with the given import DLL names."""
    delay = delay or []
    section_rva = 0x1000
    body = bytearray()

    def place_names(names: list[str]) -> list[int]:
        rvas = []
        for n in names:
            rvas.append(section_rva + len(body))
            body.extend(n.encode() + b"\0")
        return rvas

    imp_name_rvas = place_names(imports)
    delay_name_rvas = place_names(delay)
    imp_rva = section_rva + len(body)
    for rva in imp_name_rvas:
        body.extend(struct.pack("<IIIII", 0, 0, 0, rva, 0x2000))
    body.extend(b"\0" * 20)
    delay_rva = section_rva + len(body)
    for rva in delay_name_rvas:
        body.extend(struct.pack("<IIIIIIII", 1, rva, 0, 0, 0, 0, 0, 0))
    if delay:
        body.extend(b"\0" * 32)

    dos = bytearray(b"MZ" + b"\0" * 0x3E)
    struct.pack_into("<I", dos, 0x3C, 0x40)
    coff = struct.pack("<HHIIIHH", 0x8664 if plus else 0x14C, 1, 0, 0, 0, 240 if plus else 224, 0x22)
    nopts = 112 if plus else 96
    opt = bytearray(nopts + 16 * 8)
    struct.pack_into("<H", opt, 0, 0x20B if plus else 0x10B)
    struct.pack_into("<I", opt, nopts - 4, 16)
    dd = nopts
    struct.pack_into("<II", opt, dd + 8 * 1, imp_rva, 20 * (len(imports) + 1))
    if delay:
        struct.pack_into("<II", opt, dd + 8 * 13, delay_rva, 32 * (len(delay) + 1))
    sec = struct.pack(
        "<8sIIIIIIHHI",
        b".rdata\0\0",
        len(body),
        section_rva,
        len(body),
        0x200,
        0,
        0,
        0,
        0,
        0x40000040,
    )
    head = bytes(dos) + b"PE\0\0" + coff + bytes(opt) + sec
    head = head.ljust(0x200, b"\0")
    return head + bytes(body)


def run(paths: list[Path]) -> tuple[int, str]:
    out = io.StringIO()
    with redirect_stdout(out):
        code = checker.main([str(p) for p in paths])
    return code, out.getvalue()


class PeImportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def write(self, name: str, data: bytes) -> Path:
        p = self.dir / name
        p.write_bytes(data)
        return p

    def test_static_crt_imports_pass(self) -> None:
        p = self.write("ok.exe", build_pe(["KERNEL32.dll", "ntdll.dll", "bcrypt.dll"]))
        code, out = run([p])
        self.assertEqual(code, 0, out)

    def test_ucrt_api_sets_are_allowed(self) -> None:
        p = self.write(
            "ucrt.exe",
            build_pe(["kernel32.dll", "api-ms-win-crt-runtime-l1-1-0.dll", "ucrtbase.dll"]),
        )
        code, out = run([p])
        self.assertEqual(code, 0, out)

    def test_vcruntime_fails_case_insensitively(self) -> None:
        for dll in ("VCRUNTIME140.dll", "vcruntime140_1.dll", "MSVCP140.dll", "concrt140.dll"):
            p = self.write("bad.exe", build_pe(["kernel32.dll", dll]))
            code, out = run([p])
            self.assertEqual(code, 1, dll)
            self.assertIn(dll, out)

    def test_delay_loaded_redistributable_fails(self) -> None:
        p = self.write("delay.exe", build_pe(["kernel32.dll"], delay=["VCRUNTIME140.dll"]))
        code, out = run([p])
        self.assertEqual(code, 1, out)

    def test_pe32_is_read(self) -> None:
        p = self.write("pe32.exe", build_pe(["kernel32.dll", "VCRUNTIME140.dll"], plus=False))
        self.assertEqual(
            sorted(checker.pe_imports(p.read_bytes())), ["VCRUNTIME140.dll", "kernel32.dll"]
        )

    def test_non_pe_fails(self) -> None:
        p = self.write("text.exe", b"#!/bin/sh\n")
        code, out = run([p])
        self.assertEqual(code, 1)
        self.assertIn("cannot read PE imports", out)

    def test_one_bad_file_fails_the_run(self) -> None:
        good = self.write("good.exe", build_pe(["kernel32.dll"]))
        bad = self.write("bad.exe", build_pe(["kernel32.dll", "VCRUNTIME140.dll"]))
        code, _ = run([good, bad])
        self.assertEqual(code, 1)


class StaticCrtConfigTests(unittest.TestCase):
    def test_windows_msvc_targets_link_crt_statically(self) -> None:
        cfg = tomllib.loads((ROOT / ".cargo" / "config.toml").read_text())
        for target in ("x86_64-pc-windows-msvc", "aarch64-pc-windows-msvc"):
            flags = cfg.get("target", {}).get(target, {}).get("rustflags", [])
            joined = " ".join(flags)
            self.assertIn("target-feature=+crt-static", joined, target)

    def test_workflows_check_windows_imports(self) -> None:
        for wf in ("release.yml", "build.yml", "ci-full.yml"):
            text = (ROOT / ".github" / "workflows" / wf).read_text()
            self.assertIn("scripts/ci/check-windows-pe-imports.py", text, wf)


if __name__ == "__main__":
    unittest.main()
