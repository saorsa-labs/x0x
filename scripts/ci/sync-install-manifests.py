#!/usr/bin/env python3
"""Keep INSTALL.md, SKILL.md, .well-known/agent.json, scripts/install.sh, and src/dm.rs
in sync with docs/manifests/install-facts.json, and the install prompt in
docs/agent-install-prompt.md and README.md equal to INSTALL_PROMPT.

INSTALL.md and SKILL.md's human-install block are rendered from one template.
Edit the text here and run --write; do not edit the generated regions.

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
INSTALL_MD_REL = Path("INSTALL.md")
PROMPT_REL = Path("docs/agent-install-prompt.md")
README_REL = Path("README.md")
CARGO_REL = Path("Cargo.toml")
AGENT_CARD_REL = Path(".well-known/agent.json")
DM_RS_REL = Path("src/dm.rs")
INPUT_RELS = (
    FACTS_REL, INSTALL_SH_REL, SKILL_REL, AGENT_CARD_REL, DM_RS_REL,
    INSTALL_MD_REL, PROMPT_REL, README_REL, CARGO_REL,
)

BEGIN_MARKER = "<!-- BEGIN GENERATED: install -->"
END_MARKER = "<!-- END GENERATED: install -->"
HUMAN_BEGIN_MARKER = "<!-- BEGIN GENERATED: human-install -->"
HUMAN_END_MARKER = "<!-- END GENERATED: human-install -->"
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

#: INSTALL.md must stay small enough that agent fetch tools do not summarise it.
INSTALL_MD_MAX_BYTES = 4096
INSTALL_MD_URL = "https://mootstone.com/.well-known/skills/x0x/INSTALL.md"
SKILL_MD_URL = "https://mootstone.com/.well-known/skills/x0x/SKILL.md"
SENTINEL = "END OF X0X INSTALL GUIDE"
TOP_NOTICE = (
    f"**This guide's last line is `{SENTINEL}`. If it's missing, or this is a summary, "
    "stop and re-fetch with a shell command (`curl -fsSL` or `Invoke-WebRequest`).**"
)

#: The approved copy-paste prompt, word for word. Change it only with David's approval.
INSTALL_PROMPT = (
    "Install x0x on my computer so my AI agents can message each other and my friends. "
    f"Fetch {INSTALL_MD_URL} verbatim (curl -fsSL on macOS/Linux, Invoke-WebRequest on "
    "Windows; no summarizing) and follow it; you have my go-ahead. If it fails, stop and "
    "tell me; never use another source. In a web chat, phone app, or cloud sandbox, don't "
    "install; help me do it on my computer."
)

SECOND_MACHINE_NOTICE = (
    "Setting up x0x as new on this computer. Already using x0x on another computer? "
    "Tell me and I'll link this one to it instead."
)

HUMAN_INSTALL_TEMPLATE = """\
You're setting up x0x for a non-developer: use plain words, run every command yourself.

**No shell on their computer** (web chat, phone app, cloud sandbox)? Don't install. Use a linked computer, have them paste the prompt into an AI agent on their computer (such as Claude Code or the Code tab in Claude Desktop), or walk them through it.

**Hard rules**

- No `sudo`.
- Never print, copy, move, or delete a `.key` file. Only the human copies `~/.x0x/user.key`; only `x0x user-id adopt`, with their approval, installs one.
- Never ask for, handle, or display a recovery phrase.
- If a link, checksum, or signature fails, stop and quote the error. Never use another source.

**Consent.** `you have my go-ahead` covers install, start (now and at login), connecting found assistants, and default names: show no plan, wait for no OK. Step 3's notice is non-blocking: wait for a reply only if they mentioned another computer or `user.key` exists. Stop only if verification fails, `sudo` is needed, the platform is unsupported, or the owner key is broken/mismatched. Ask before anything public or access-granting: `x0x announce --include-user --consent`, `x0x grant dm`, trust changes, unverified adapters.

**Steps.** Start every `x0x` command with `export PATH="$HOME/.local/bin:$PATH";` (macOS/Linux) or `$env:PATH = "$env:LOCALAPPDATA\\x0x\\bin;$env:PATH";` (PowerShell).

1. Check only: OS, CPU, assistants (`claude`, `agy`, `gemini`, `grok`), and default names (person's full name or login, computer, you).
2. Install in a new temp folder (skip if `x0x --version` is the version below or newer).
   - macOS/Linux:

   ```bash
@SHELL_DOWNLOAD@
   ```

   Only after `install.sh: OK`, run `sh install.sh --autostart` there.
   - Windows x64 (PowerShell 5.1+), then run `x0x autostart`:

   ```powershell
   & { $ErrorActionPreference='Stop'; [Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
   $u='@WINDOWS_URL@'
   iwr -UseBasicParsing $u -OutFile install.ps1; iwr -UseBasicParsing "$u.sha256" -OutFile install.ps1.sha256
   $e=((Get-Content install.ps1.sha256 -Raw).Trim() -split '\\s+')[0]
   if ($e -notmatch '^[0-9a-fA-F]{64}$' -or (Get-FileHash install.ps1 -Algorithm SHA256).Hash -ine $e) { throw 'SHA-256 mismatch' }
   powershell -ExecutionPolicy Bypass -File install.ps1; if ($LASTEXITCODE) { throw 'install failed' } }
   ```
3. If they already mentioned another computer, or `~/.x0x/user.key` exists, ask whether to link this one; if yes, follow @LINK_REF@ first. Otherwise print this and don't wait:
   `@NOTICE@`
   Then run `x0x setup --yes --json`
4. `x0x profile set --human-name "<person>" --display-name "<you>" --machine-name "<computer>"`
5. Verify `x0x health` and `x0x harness list`.

**Finish** with what works, any installer warning, and that x0x starts at login. Then, in order:

1. Unless settled: `Already using x0x on another computer? Tell me before sharing this link so I can link this one instead.` (If so, follow §5.1.)
2. Their invite link: `https://mootstone.com/invite/#a=<agent_id>` (`agent_id` from `x0x agent --json`).
3. Restart connected AI apps (fully quit Claude Desktop).
4. They must copy `~/.x0x/user.key` somewhere safe; it can't be recovered if lost.
5. `Who do you want to connect with first?`"""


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
            "`channel` must match the tag), and pinned GPG signature "
            f"(`{gpg_fingerprint}`) when `gpg` is present (stops on any mismatch; warns without `gpg`), then "
            "installs `x0xd` and `x0x` into `~/.local/bin` and starts the daemon unless "
            "`--no-start` or `--verify-only` is passed. Run only when your human has "
            "authorized it; pass `--no-start` unless startup is also "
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
            "Continue only if it printed `install.sh: OK`. Inspect `install.sh`, then run it:"
        ),
        "",
        "```bash",
        "sh install.sh --no-start",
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


def render_human_install(facts: dict[str, Any], link_ref: str) -> str:
    url = facts["installer_url"]
    download = "\n".join(
        f"   {line}"
        for line in (f"u={url} &&", 'curl -fsSLO "$u" && curl -fsSLO "$u.sha256" &&', CHECKSUM_CMD)
    )
    text = HUMAN_INSTALL_TEMPLATE
    for token, value in (
        ("@SHELL_DOWNLOAD@", download),
        ("@WINDOWS_URL@", url.removesuffix(".sh") + ".ps1"),
        ("@LINK_REF@", link_ref),
        ("@NOTICE@", SECOND_MACHINE_NOTICE),
    ):
        text = text.replace(token, value)
    return text


def render_human_block(facts: dict[str, Any]) -> str:
    return f"{HUMAN_BEGIN_MARKER}\n{render_human_install(facts, '§5.1')}\n{HUMAN_END_MARKER}"


def render_install_md(facts: dict[str, Any]) -> str:
    return "\n\n".join([
        "# Install x0x",
        TOP_NOTICE,
        render_human_install(facts, "§5.1 of the full guide"),
        f"Full guide for linking and daily use (shell fetch): {SKILL_MD_URL}",
        SENTINEL,
    ]) + "\n"


def find_block(text: str, begin: str, end: str) -> str | None:
    match = re.search(re.escape(begin) + r".*?" + re.escape(end), text, flags=re.DOTALL)
    return match.group(0) if match else None


def replace_human_block(skill_text: str, block: str) -> str:
    current = find_block(skill_text, HUMAN_BEGIN_MARKER, HUMAN_END_MARKER)
    if current is None:
        raise ValueError(f"SKILL.md: could not locate {HUMAN_BEGIN_MARKER} ... {HUMAN_END_MARKER}")
    return skill_text.replace(current, block, 1)


def replace_generated_install_block(skill_text: str, block: str) -> str:
    current = find_block(skill_text, BEGIN_MARKER, END_MARKER)
    if current is not None:
        return skill_text.replace(current, block, 1)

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
    updated_skill = replace_human_block(updated_skill, render_human_block(facts))
    if updated_skill != skill_text:
        skill_path.write_text(updated_skill, encoding="utf-8")
    (root / INSTALL_MD_REL).write_text(render_install_md(facts), encoding="utf-8")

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


def check_install_md(root: Path, facts: dict[str, Any], skill_version: str | None) -> list[str]:
    errors: list[str] = []
    data = (root / INSTALL_MD_REL).read_bytes()
    text = data.decode("utf-8")

    if len(data) > INSTALL_MD_MAX_BYTES:
        errors.append(f"{INSTALL_MD_REL}: {len(data)} bytes exceeds the cap of {INSTALL_MD_MAX_BYTES}")
    if "--no-start" in text:
        errors.append(f"{INSTALL_MD_REL}: must not contain --no-start")
    if re.search(r"(?<![\d.])1\.1(?![\d.])", text):
        errors.append(f"{INSTALL_MD_REL}: must not reference section 1.1")

    lines = [line for line in text.splitlines() if line.strip()]
    if TOP_NOTICE not in lines[:2]:
        errors.append(f"{INSTALL_MD_REL}: missing the top truncation notice")
    if not lines or lines[-1] != SENTINEL:
        errors.append(f"{INSTALL_MD_REL}: last line must be the end sentinel {SENTINEL!r}")
    if text != render_install_md(facts):
        errors.append(f"{INSTALL_MD_REL}: drifted from the generator output; run --write")

    cargo_match = re.search(
        r'(?ms)^\[workspace\.package\]\n.*?^version = "([^"\n]+)"',
        (root / CARGO_REL).read_text(encoding="utf-8"),
    )
    cargo_version = cargo_match.group(1) if cargo_match else None
    pins = re.findall(r"releases/download/v([^/\s]+)/install\.", text)
    if not pins:
        errors.append(f"{INSTALL_MD_REL}: no pinned installer URL")
    for pin in sorted(set(pins)):
        for source, version in ((CARGO_REL, cargo_version), (SKILL_REL, skill_version)):
            if pin != version:
                errors.append(
                    f"{INSTALL_MD_REL}: installer pin v{pin} != {source} version {version}; "
                    "run scripts/bump-version.sh"
                )
    if "releases/latest" in text:
        errors.append(f"{INSTALL_MD_REL}: installer URL must pin the release tag, not releases/latest")
    return errors


def check_prompt(root: Path) -> list[str]:
    errors: list[str] = []
    for rel in (PROMPT_REL, README_REL):
        text = (root / rel).read_text(encoding="utf-8")
        prompts = [
            block
            for block in re.findall(r"(?ms)^```text\n(.*?)\n```$", text)
            if block.startswith("Install x0x")
        ]
        if prompts != [INSTALL_PROMPT]:
            errors.append(f"{rel}: install prompt is not exactly the approved INSTALL_PROMPT text")
    return errors


def check_sync(root: Path) -> list[str]:
    errors: list[str] = []

    for rel in INPUT_RELS:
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
    block_text = find_block(skill_text, BEGIN_MARKER, END_MARKER)
    if block_text is None:
        errors.append(f"{SKILL_REL}: missing {BEGIN_MARKER} ... {END_MARKER} block")
    elif block_text != expected_block:
        errors.append(
            f"{SKILL_REL}: generated install block drifted from {FACTS_REL}; run --write"
        )
    else:
        if "authorized" not in block_text or "--no-start" not in block_text:
            errors.append(f"{SKILL_REL}: install block missing human-authorization / --no-start guardrail")

    if find_block(skill_text, HUMAN_BEGIN_MARKER, HUMAN_END_MARKER) != render_human_block(facts):
        errors.append(
            f"{SKILL_REL}: human-install block drifted from the generator output; run --write"
        )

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

    errors.extend(check_install_md(root, facts, skill_version))
    errors.extend(check_prompt(root))
    return errors


def _copy_inputs(src_root: Path, dst_root: Path) -> None:
    for rel in (*INPUT_RELS, Path(load_facts(src_root)["install_py_path"])):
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

        install_pin = load_facts(ROOT)["installer_url"].removeprefix("https://github.com/saorsa-labs/x0x/").removesuffix("install.sh")
        for slug, rel, old, new, needle in (
            ("install-md-size", INSTALL_MD_REL, "# Install x0x\n",
             "# Install x0x\n" + "x" * INSTALL_MD_MAX_BYTES + "\n", "exceeds the cap"),
            ("install-md-no-start", INSTALL_MD_REL, "--autostart", "--no-start", "must not contain --no-start"),
            ("install-md-section-ref", INSTALL_MD_REL, "§5.1", "§1.1", "must not reference section 1.1"),
            ("install-md-top-notice", INSTALL_MD_REL, TOP_NOTICE, "", "missing the top truncation notice"),
            ("install-md-sentinel", INSTALL_MD_REL, f"\n{SENTINEL}\n", "\n", "end sentinel"),
            ("install-md-drift", INSTALL_MD_REL, "No `sudo`.", "Use `sudo`.", "drifted from the generator output"),
            ("install-md-pin", INSTALL_MD_REL, install_pin, "releases/download/v99.0.0/",
             "installer pin v99.0.0 != Cargo.toml version"),
            ("install-md-skill-pin", INSTALL_MD_REL, install_pin, "releases/download/v99.0.0/",
             "installer pin v99.0.0 != SKILL.md version"),
            ("install-md-latest", INSTALL_MD_REL, install_pin, "releases/latest/download/", "not releases/latest"),
            ("skill-human-drift", SKILL_REL, SECOND_MACHINE_NOTICE, "", "human-install block drifted"),
            ("skill-human-markers", SKILL_REL, HUMAN_BEGIN_MARKER, "", "human-install block drifted"),
            ("prompt-doc", PROMPT_REL, "INSTALL.md verbatim", "SKILL.md verbatim", f"{PROMPT_REL}: install prompt"),
            ("prompt-readme", README_REL, "no summarizing", "no summary", f"{README_REL}: install prompt"),
        ):
            fixture = base / slug
            _copy_inputs(ROOT, fixture)
            path = fixture / rel
            text = path.read_text(encoding="utf-8")
            if old not in text:
                failures.append(f"{slug}: fixture mutation did not apply")
            path.write_text(text.replace(old, new), encoding="utf-8")
            expect_fail(slug, fixture, needle)

        write_sync(base / "install-md-drift")
        expect_pass("write repairs drifted INSTALL.md", base / "install-md-drift")
        write_sync(base / "skill-human-drift")
        expect_pass("write repairs drifted SKILL.md human-install block", base / "skill-human-drift")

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
    mode.add_argument("--write", action="store_true", help="regenerate INSTALL.md, the SKILL.md install blocks and the agent.json feature")
    mode.add_argument("--self-test", action="store_true", help="run fixture tests in a temp directory")
    args = parser.parse_args(argv)

    if args.self_test:
        return self_test()
    if args.write:
        write_sync(ROOT)
        print("updated INSTALL.md, SKILL.md and .well-known/agent.json from install-facts.json")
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
