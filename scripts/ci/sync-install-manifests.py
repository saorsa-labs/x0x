#!/usr/bin/env python3
"""Keep SKILL.md, .well-known/agent.json, scripts/install.sh, and src/dm.rs in sync
with docs/manifests/install-facts.json.

Usage:
  python3 scripts/ci/sync-install-manifests.py [--check]
  python3 scripts/ci/sync-install-manifests.py --write
  python3 scripts/ci/sync-install-manifests.py --self-test
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]

FACTS_REL = Path("docs/manifests/install-facts.json")
INSTALL_SH_REL = Path("scripts/install.sh")
SKILL_REL = Path("SKILL.md")
AGENT_CARD_REL = Path(".well-known/agent.json")
DM_RS_REL = Path("src/dm.rs")

BEGIN_MARKER = "<!-- BEGIN GENERATED: install -->"
END_MARKER = "<!-- END GENERATED: install -->"
LEGACY_DM_LIMIT = "16 MB max payload"

#: Cross-platform SHA-256 check: `sha256sum` on Linux, `shasum` on macOS.
#: The line deliberately does not end in `&&` or `\\`: a trailing `&& \\`
#: would splice the following `# inspect` comment onto the `&&` line and run
#: `sh install.sh` straight after the check, and copying only the download
#: lines would leave a shell waiting for more input.
CHECKSUM_CMD = (
    "{ if command -v sha256sum >/dev/null 2>&1; then LC_ALL=C sha256sum -c install.sh.sha256;"
    " else LC_ALL=C shasum -a 256 -c install.sh.sha256; fi; }"
)


def expected_dm_feature(max_payload_bytes: int) -> str:
    return f"{max_payload_bytes:,} byte max payload (/direct/send)"


def load_facts(root: Path) -> dict[str, Any]:
    return json.loads((root / FACTS_REL).read_text(encoding="utf-8"))


def parse_install_sh_flags(install_sh_text: str) -> tuple[set[str], str]:
    case_match = re.search(
        r'while \[ \$# -gt 0 \]; do\s+case "\$1" in(.*?)^\s*esac',
        install_sh_text,
        flags=re.DOTALL | re.MULTILINE,
    )
    if not case_match:
        raise ValueError("scripts/install.sh: could not locate option case block")

    case_body = case_match.group(1)
    flags: set[str] = set()
    for line in case_body.splitlines():
        stripped = line.strip()
        if not stripped.endswith(")") or stripped.startswith("*"):
            continue
        pattern = stripped[:-1].strip()
        for alt in pattern.split("|"):
            tok = alt.strip()
            if tok.startswith("-"):
                flags.add(tok.split("=", 1)[0])

    usage_match = re.search(
        r"cat <<'USAGE'\n(.*?)\nUSAGE",
        install_sh_text,
        flags=re.DOTALL,
    )
    usage_text = usage_match.group(1) if usage_match else ""
    return flags, usage_text


def parse_dm_max_payload_bytes(dm_rs_text: str) -> int:
    match = re.search(
        r"pub const MAX_PAYLOAD_BYTES:\s*usize\s*=\s*([0-9_]+);",
        dm_rs_text,
    )
    if not match:
        raise ValueError("src/dm.rs: could not locate pub const MAX_PAYLOAD_BYTES")
    return int(match.group(1).replace("_", ""))


def render_install_block(facts: dict[str, Any]) -> str:
    installer_url = facts["installer_url"]
    install_py_path = facts["install_py_path"]
    gpg_fingerprint = facts["verification"]["gpg_fingerprint"]

    flags_by_name = {item["flag"]: item for item in facts["installer_flags"]}
    ordered_flags: list[str] = []
    seen: set[str] = set()
    desc_map = {
        "--name": "named instance",
        "--no-start": "install without starting",
        "--verify-only": "download and verify only",
        "--autostart": "start on boot",
    }
    for item in facts["installer_flags"]:
        flag = item["flag"]
        if flag in seen:
            continue
        if flag == "-h" and "--help" in flags_by_name:
            ordered_flags.append("`-h`/`--help`")
            seen.update({"-h", "--help"})
            continue
        if flag == "--help" and "-h" in flags_by_name and "-h" in seen:
            continue
        seen.add(flag)
        arg = item.get("arg")
        label = f"`{flag} <{arg}>`" if arg else f"`{flag}`"
        note = desc_map.get(flag)
        ordered_flags.append(f"{label} ({note})" if note else label)

    flags_line = ", ".join(ordered_flags)

    return "\n".join([
        BEGIN_MARKER,
        (
            "**Option A: verified shell installer** — downloads the release, verifies "
            "SHA-256, sidecar checksum, signed ML-DSA-65 release manifest (`version` and "
            f"`channel` verified against the resolved tag), and pinned GPG signature "
            f"(`{gpg_fingerprint}`) when `gpg` is present (stops on any mismatch; warns if `gpg` is absent), then "
            "installs `x0xd` and `x0x` into `~/.local/bin` and starts the daemon unless "
            "`--no-start` or `--verify-only` is passed. Run only when your human has "
            "authorized the install; pass `--no-start` unless daemon startup is also "
            "authorized, then follow §1.2."
        ),
        "",
        "```bash",
        f"curl -fsSLO {installer_url} &&",
        f"curl -fsSLO {installer_url}.sha256 &&",
        CHECKSUM_CMD,
        "```",
        "",
        (
            "Continue only if the check printed `install.sh: OK`; otherwise stop and "
            "download again. Inspect `install.sh`, then run it:"
        ),
        "",
        "```bash",
        "sh install.sh --no-start   # omit --no-start only when startup is authorized",
        "```",
        "",
        f"Flags: {flags_line}.",
        "",
        (
            f"**Option B: Python installer** — [`{install_py_path}`]"
            f"(https://github.com/saorsa-labs/x0x/blob/main/{install_py_path}) "
            "installs `SKILL.md` and `x0xd` with pinned GPG verification (requires `gpg`) "
            "and does not start the daemon."
        ),
        "",
        "**Option C: from source** — `cargo build --release --bin x0xd --bin x0x` (requires Rust).",
        "**Option D: as a Rust library** — add `x0x = { git = \"https://github.com/saorsa-labs/x0x\", tag = \"<tag>\" }` from [Releases](https://github.com/saorsa-labs/x0x/releases) (crates.io publishing is paused; no daemon needed).",
        END_MARKER,
    ])


def replace_generated_install_block(skill_text: str, block: str) -> str:
    pattern = re.compile(
        re.escape(BEGIN_MARKER) + r".*?" + re.escape(END_MARKER),
        flags=re.DOTALL,
    )
    if pattern.search(skill_text):
        return pattern.sub(lambda _: block, skill_text, count=1)

    legacy_section = re.compile(
        r"(### 1\.1 Install\n\n).*?(?=\n### 1\.2 )",
        flags=re.DOTALL,
    )
    if legacy_section.search(skill_text):
        return legacy_section.sub(lambda m: m.group(1) + block + "\n", skill_text, count=1)

    raise ValueError("SKILL.md: could not locate generated install markers or ### 1.1 Install section")


def write_sync(root: Path) -> None:
    facts = load_facts(root)
    block = render_install_block(facts)

    skill_path = root / SKILL_REL
    skill_text = skill_path.read_text(encoding="utf-8")
    updated_skill = replace_generated_install_block(skill_text, block)
    if updated_skill != skill_text:
        skill_path.write_text(updated_skill, encoding="utf-8")

    card_path = root / AGENT_CARD_REL
    card_text = card_path.read_text(encoding="utf-8")
    card = json.loads(card_text)
    target_feature = expected_dm_feature(facts["direct_send_max_payload_bytes"])
    dm_cap = next(
        (cap for cap in card.get("capabilities", []) if cap.get("type") == "direct-messaging"),
        None,
    )
    if dm_cap is None:
        raise ValueError(".well-known/agent.json: missing direct-messaging capability")

    features = dm_cap.get("features", [])
    if target_feature not in features:
        old_feat = next(
            (f for f in features if f == LEGACY_DM_LIMIT or "max payload" in f),
            None,
        )
        if old_feat is not None and f'"{old_feat}"' in card_text:
            card_path.write_text(
                card_text.replace(f'"{old_feat}"', f'"{target_feature}"', 1),
                encoding="utf-8",
            )
        else:
            dm_cap["features"] = [
                f for f in features if f != LEGACY_DM_LIMIT and "max payload" not in f
            ] + [target_feature]
            card_path.write_text(
                json.dumps(card, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )


def _flag_present(text: str, flag: str) -> bool:
    return bool(re.search(r"(?<![A-Za-z0-9-])" + re.escape(flag) + r"(?![A-Za-z0-9-])", text))


def check_sync(root: Path) -> list[str]:
    errors: list[str] = []

    for rel in (FACTS_REL, INSTALL_SH_REL, SKILL_REL, AGENT_CARD_REL, DM_RS_REL):
        if not (root / rel).is_file():
            errors.append(f"{rel}: missing")
    if errors:
        return errors

    facts = load_facts(root)
    install_sh_text = (root / INSTALL_SH_REL).read_text(encoding="utf-8")
    skill_text = (root / SKILL_REL).read_text(encoding="utf-8")
    card_text = (root / AGENT_CARD_REL).read_text(encoding="utf-8")
    dm_rs_text = (root / DM_RS_REL).read_text(encoding="utf-8")

    try:
        sh_flags, usage_text = parse_install_sh_flags(install_sh_text)
    except ValueError as exc:
        errors.append(str(exc))
        sh_flags, usage_text = set(), ""

    facts_flags = {item["flag"] for item in facts.get("installer_flags", [])}
    if sh_flags and facts_flags != sh_flags:
        errors.append(
            f"{FACTS_REL}: installer_flags {sorted(facts_flags)} != scripts/install.sh flags {sorted(sh_flags)}"
        )
    for flag in facts_flags:
        if usage_text and not _flag_present(usage_text, flag):
            errors.append(f"{INSTALL_SH_REL}: usage() is missing flag {flag}")

    forbidden = facts.get("forbidden_flags", [])
    for flag in forbidden:
        if flag in sh_flags or _flag_present(usage_text, flag):
            errors.append(f"{INSTALL_SH_REL}: forbidden flag {flag} appears as a supported flag")
        if _flag_present(skill_text, flag):
            errors.append(f"{SKILL_REL}: forbidden flag {flag} must not appear as an option")

    install_py = root / facts["install_py_path"]
    if not install_py.is_file():
        errors.append(f"{FACTS_REL}: install_py_path {facts['install_py_path']} does not exist")

    try:
        dm_limit = parse_dm_max_payload_bytes(dm_rs_text)
    except ValueError as exc:
        errors.append(str(exc))
        dm_limit = None

    facts_limit = facts.get("direct_send_max_payload_bytes")
    if dm_limit is not None and dm_limit != facts_limit:
        errors.append(
            f"{DM_RS_REL}: MAX_PAYLOAD_BYTES={dm_limit} != {FACTS_REL} direct_send_max_payload_bytes={facts_limit}"
        )

    expected_block = render_install_block(facts)
    block_match = re.search(
        re.escape(BEGIN_MARKER) + r".*?" + re.escape(END_MARKER),
        skill_text,
        flags=re.DOTALL,
    )
    if not block_match:
        errors.append(f"{SKILL_REL}: missing {BEGIN_MARKER} ... {END_MARKER} block")
    elif block_match.group(0) != expected_block:
        errors.append(
            f"{SKILL_REL}: generated install block drifted from {FACTS_REL}; run --write"
        )
    else:
        block_text = block_match.group(0)
        if "authorized" not in block_text or "--no-start" not in block_text:
            errors.append(f"{SKILL_REL}: install block missing human-authorization / --no-start guardrail")

    version_match = re.search(r"(?m)^version:\s*(\S+)", skill_text)
    skill_version = version_match.group(1) if version_match else None
    for pin in sorted(set(re.findall(r"releases/download/v([^/\s]+)/install\.", skill_text))):
        if pin != skill_version:
            errors.append(
                f"{SKILL_REL}: installer pin v{pin} != frontmatter version {skill_version}; "
                "run scripts/bump-version.sh"
            )
    if "releases/latest/download/install." in skill_text:
        errors.append(f"{SKILL_REL}: installer URL must pin the release tag, not releases/latest")

    if "| sh" in skill_text:
        errors.append(f"{SKILL_REL}: must not instruct pipe-to-shell ('| sh')")
    for block in re.findall(r"```(?:bash|sh)\n(.*?)```", skill_text, flags=re.DOTALL):
        lines = [ln.strip() for ln in block.splitlines() if ln.strip() and not ln.strip().startswith("#")]
        verified = False
        for ln in lines:
            if "sha256sum -c" in ln or "shasum -a 256 -c" in ln:
                verified = True
                # Chained on the same line (`... -c install.sh.sha256 && sh install.sh`)
                # is fail-closed too.
                if "&&" in ln.split("-c install.sh.sha256", 1)[-1] and "sh install.sh" in ln:
                    verified = False
            elif verified and re.match(r"^(sh|bash)\s+(\./)?install\.sh\b", ln):
                errors.append(
                    f"{SKILL_REL}: `sh install.sh` shares a fenced block with the checksum "
                    "check but is not `&&`-chained to it; a failed check would still run it"
                )
                break

    if re.search(r"\b(?:less|more)\b[^\n]*\binstall\.sh\b", skill_text):
        errors.append(f"{SKILL_REL}: must not use interactive pager on install.sh")
    if "cargo add x0x" in skill_text:
        errors.append(f"{SKILL_REL}: must not suggest stale crates.io 'cargo add x0x'")

    formatted_limit = f"{facts_limit:,}"
    if not any("/direct/send" in line and formatted_limit in line for line in skill_text.splitlines()):
        errors.append(f"{SKILL_REL}: missing DM payload limit {formatted_limit} on /direct/send")

    if LEGACY_DM_LIMIT in card_text:
        errors.append(f"{AGENT_CARD_REL}: still contains stale {LEGACY_DM_LIMIT!r}")

    try:
        card = json.loads(card_text)
    except json.JSONDecodeError as exc:
        errors.append(f"{AGENT_CARD_REL}: invalid JSON: {exc}")
    else:
        target_feature = expected_dm_feature(facts_limit)
        dm_cap = next(
            (cap for cap in card.get("capabilities", []) if cap.get("type") == "direct-messaging"),
            None,
        )
        if dm_cap is None:
            errors.append(f"{AGENT_CARD_REL}: missing direct-messaging capability")
        elif target_feature not in dm_cap.get("features", []):
            errors.append(
                f"{AGENT_CARD_REL}: direct-messaging features missing {target_feature!r}"
            )

    return errors


def _copy_inputs(src_root: Path, dst_root: Path) -> None:
    rels = (
        FACTS_REL,
        INSTALL_SH_REL,
        SKILL_REL,
        AGENT_CARD_REL,
        DM_RS_REL,
        Path(load_facts(src_root)["install_py_path"]),
    )
    for rel in rels:
        src = src_root / rel
        dst = dst_root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)


def self_test() -> int:
    failures: list[str] = []

    def expect_pass(name: str, root: Path) -> None:
        errs = check_sync(root)
        if errs:
            failures.append(f"{name}: expected pass, got {errs}")
        else:
            print(f"self-test pass  {name}")

    def expect_fail(name: str, root: Path, needle: str) -> None:
        errs = check_sync(root)
        if not any(needle in err for err in errs):
            failures.append(f"{name}: expected {needle!r} in {errs}")
        else:
            print(f"self-test fail-as-expected  {name}")

    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)

        clean = base / "clean"
        _copy_inputs(ROOT, clean)
        expect_pass("clean repo copy", clean)

        drifted_skill = base / "drifted-skill"
        _copy_inputs(ROOT, drifted_skill)
        skill_path = drifted_skill / SKILL_REL
        skill_path.write_text(
            skill_path.read_text(encoding="utf-8").replace(
                "verified shell installer", "outdated shell installer", 1
            ),
            encoding="utf-8",
        )
        expect_fail("drifted SKILL.md install block", drifted_skill, "generated install block drifted")
        write_sync(drifted_skill)
        expect_pass("write repairs drifted SKILL.md", drifted_skill)

        forbidden_flag = base / "forbidden-flag"
        _copy_inputs(ROOT, forbidden_flag)
        skill_path = forbidden_flag / SKILL_REL
        skill_path.write_text(
            skill_path.read_text(encoding="utf-8") + "\n# bad: --start\n",
            encoding="utf-8",
        )
        expect_fail("forbidden --start flag in SKILL.md", forbidden_flag, "forbidden flag --start")

        for slug, cmd in (
            ("pager-less", "less install.sh"),
            ("pager-more-rel", "more ./install.sh"),
        ):
            pager_skill = base / slug
            _copy_inputs(ROOT, pager_skill)
            skill_path = pager_skill / SKILL_REL
            skill_path.write_text(
                skill_path.read_text(encoding="utf-8") + f"\n{cmd}\n",
                encoding="utf-8",
            )
            expect_fail(f"interactive pager ({cmd}) in SKILL.md", pager_skill, "interactive pager")

        for slug, old, new, needle in (
            ("version-mismatch", r"(?m)^version: .*", "version: 99.0.0", "!= frontmatter version 99.0.0"),
            ("latest-url", r"releases/download/v[^/]+/install\.ps1", "releases/latest/download/install.ps1", "not releases/latest"),
        ):
            pin_skill = base / slug
            _copy_inputs(ROOT, pin_skill)
            skill_path = pin_skill / SKILL_REL
            text, count = re.subn(old, new, skill_path.read_text(encoding="utf-8"), count=1)
            if count != 1:
                failures.append(f"{slug}: fixture mutation did not apply")
            skill_path.write_text(text, encoding="utf-8")
            expect_fail(f"{slug} in SKILL.md", pin_skill, needle)

        drifted_limit = base / "drifted-limit"
        _copy_inputs(ROOT, drifted_limit)
        skill_path = drifted_limit / SKILL_REL
        skill_path.write_text(
            skill_path.read_text(encoding="utf-8").replace("49,152", "16 MB"),
            encoding="utf-8",
        )
        expect_fail("missing 49,152 limit in SKILL.md", drifted_limit, "missing DM payload limit")

        drifted_card = base / "drifted-card"
        _copy_inputs(ROOT, drifted_card)
        card_path = drifted_card / AGENT_CARD_REL
        card_path.write_text(
            card_path.read_text(encoding="utf-8").replace(
                "49,152 byte max payload (/direct/send)",
                LEGACY_DM_LIMIT,
            ),
            encoding="utf-8",
        )
        expect_fail("drifted agent.json payload limit", drifted_card, LEGACY_DM_LIMIT)
        write_sync(drifted_card)
        expect_pass("write repairs drifted agent.json", drifted_card)

        drifted_dm = base / "drifted-dm"
        _copy_inputs(ROOT, drifted_dm)
        dm_path = drifted_dm / DM_RS_REL
        dm_path.write_text(
            dm_path.read_text(encoding="utf-8").replace("49_152", "65_536", 1),
            encoding="utf-8",
        )
        expect_fail("src/dm.rs MAX_PAYLOAD_BYTES mismatch", drifted_dm, "MAX_PAYLOAD_BYTES=65536")

    if failures:
        for failure in failures:
            print(f"SELF-TEST FAILED  {failure}", file=sys.stderr)
        return 1
    print("sync-install-manifests self-test ok")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="verify manifests are in sync (default)")
    mode.add_argument("--write", action="store_true", help="regenerate SKILL.md install block and agent.json feature")
    mode.add_argument("--self-test", action="store_true", help="run fixture tests in a temp directory")
    args = parser.parse_args(argv)

    if args.self_test:
        return self_test()
    if args.write:
        write_sync(ROOT)
        print("updated SKILL.md and .well-known/agent.json from install-facts.json")
        return 0

    errors = check_sync(ROOT)
    if errors:
        for err in errors:
            print(f"error: {err}", file=sys.stderr)
        return 1
    print("install manifests parity ok")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
