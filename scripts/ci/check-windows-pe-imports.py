#!/usr/bin/env python3
"""Fail when a Windows exe depends on the Visual C++ redistributable (#2665).

Reads the import table (and the delay-load import table) of each PE file
given on the command line, the same information `dumpbin /dependents`
prints, and exits 1 if any of them names a redistributable runtime DLL such
as VCRUNTIME140.dll or MSVCP140.dll. Standard library only, so it runs on
Windows, Linux and macOS without extra tools.

The Universal CRT API sets (api-ms-win-crt-*.dll) and ucrtbase.dll are part
of Windows 10 and later and are allowed. With a statically linked CRT they
normally disappear as well, but they are not what #2665 is about.

Usage: python3 scripts/ci/check-windows-pe-imports.py [--print] EXE [EXE ...]
"""
from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path

# DLLs shipped only by the Visual C++ redistributable (or Visual Studio).
REDIST_PREFIXES = (
    "vcruntime",
    "msvcp",
    "msvcr",
    "concrt",
    "vccorlib",
    "vcamp",
    "vcomp",
    "mfc",
    "mfcm",
)


class PeError(ValueError):
    pass


def _u16(data: bytes, off: int) -> int:
    return struct.unpack_from("<H", data, off)[0]


def _u32(data: bytes, off: int) -> int:
    return struct.unpack_from("<I", data, off)[0]


def pe_imports(data: bytes) -> list[str]:
    """Return the DLL names in the import and delay-load import tables."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise PeError("not a PE file (missing MZ header)")
    pe = _u32(data, 0x3C)
    if data[pe : pe + 4] != b"PE\0\0":
        raise PeError("not a PE file (missing PE signature)")
    nsections = _u16(data, pe + 6)
    opt_size = _u16(data, pe + 20)
    opt = pe + 24
    magic = _u16(data, opt)
    if magic == 0x20B:  # PE32+
        dd = opt + 112
        ndirs_off = opt + 108
    elif magic == 0x10B:  # PE32
        dd = opt + 96
        ndirs_off = opt + 92
    else:
        raise PeError(f"unknown optional header magic 0x{magic:x}")
    ndirs = _u32(data, ndirs_off)

    sections = []
    table = opt + opt_size
    for i in range(nsections):
        s = table + 40 * i
        vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, s + 8)
        sections.append((vaddr, max(vsize, raw_size), raw_ptr, raw_size))

    def offset(rva: int) -> int:
        for vaddr, size, raw_ptr, raw_size in sections:
            if vaddr <= rva < vaddr + size:
                delta = rva - vaddr
                if delta >= raw_size:
                    raise PeError(f"RVA 0x{rva:x} is not backed by file data")
                return raw_ptr + delta
        raise PeError(f"RVA 0x{rva:x} is in no section")

    def cstring(off: int) -> str:
        end = data.index(b"\0", off)
        return data[off:end].decode("ascii", errors="replace")

    def directory(index: int) -> tuple[int, int]:
        if ndirs <= index:
            return (0, 0)
        return struct.unpack_from("<II", data, dd + 8 * index)

    names: list[str] = []

    # Import directory: array of 20-byte IMAGE_IMPORT_DESCRIPTORs, zero-terminated.
    rva, size = directory(1)
    if rva:
        off = offset(rva)
        while True:
            desc = struct.unpack_from("<IIIII", data, off)
            if not any(desc):
                break
            names.append(cstring(offset(desc[3])))
            off += 20

    # Delay-load import directory: 32-byte descriptors, zero-terminated.
    rva, size = directory(13)
    if rva:
        off = offset(rva)
        while True:
            attrs, name_rva = struct.unpack_from("<II", data, off)
            rest = struct.unpack_from("<IIIIII", data, off + 8)
            if not (attrs or name_rva or any(rest)):
                break
            if not attrs & 1:  # old-style descriptor with virtual addresses
                raise PeError("VA-based delay-load descriptors are not supported")
            names.append(cstring(offset(name_rva)))
            off += 32

    return names


def is_redistributable(dll: str) -> bool:
    name = dll.lower()
    if name.endswith(".dll"):
        name = name[: -len(".dll")]
    return name.startswith(REDIST_PREFIXES)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("exe", nargs="+", type=Path)
    parser.add_argument("--print", action="store_true", help="print every imported DLL")
    args = parser.parse_args(argv)

    failed = 0
    for exe in args.exe:
        try:
            names = pe_imports(exe.read_bytes())
        except (OSError, PeError, struct.error, ValueError) as err:
            print(f"::error::{exe}: cannot read PE imports: {err}")
            failed += 1
            continue
        bad = sorted({n for n in names if is_redistributable(n)}, key=str.lower)
        if args.print:
            print(f"{exe}: imports {', '.join(sorted(names, key=str.lower))}")
        if bad:
            print(
                f"::error::{exe} depends on the Visual C++ redistributable: "
                f"{', '.join(bad)} (#2665; expected a static CRT, "
                "-C target-feature=+crt-static)"
            )
            failed += 1
        elif not names:
            print(f"::error::{exe}: no imports found; not a normal Windows exe")
            failed += 1
        else:
            print(f"{exe}: no Visual C++ redistributable dependency ({len(names)} imports)")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
