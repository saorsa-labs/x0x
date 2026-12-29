#!/usr/bin/env bash
#
# Bump the project version in EVERY file the release `version_sync` gate
# checks, in one shot, so a release can never fail because one copy was
# forgotten (the recurring SKILL.md drift that broke the 0.22.1 and 0.23.0
# tags). Cargo.toml's [package] version, SKILL.md's frontmatter and installer
# pins, install-facts.json, the static agent card, the agent install docs, and
# README.md's agent-install-prompt link all MUST agree with the release tag.
# Always bump via this script (or `just bump-version`) instead of
# hand-editing these files.
#
# Usage: scripts/bump-version.sh <X.Y.Z>
#
# After running: add a `## [vX.Y.Z]` section to CHANGELOG.md, commit, and tag
# `vX.Y.Z`. The release workflow's validate gate will then pass.

set -euo pipefail

VERSION="${1:-}"
if [[ ! "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "usage: $0 <X.Y.Z>  (got: '${VERSION}')" >&2
    exit 1
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# Precompute and validate every replacement before writing any version file.
# This prevents invalid input from leaving a partial bump; it is not a
# multi-file transaction against write failures or process interruption.
python3 -B - "$VERSION" <<'PYTHON'
import json
import re
import sys
from pathlib import Path

version = sys.argv[1]
path = Path(".well-known/agent.json")
text = path.read_bytes().decode("utf-8")
card = json.loads(text)
if not isinstance(card, dict) or not isinstance(card.get("version"), str):
    raise SystemExit("Agent card must have a top-level string version")

# Walk only the top-level object with the JSON decoder, so whitespace and
# nested version fields do not matter. Replace the value's exact source span
# to preserve every unrelated byte, including the card's existing formatting.
decoder = json.JSONDecoder()

def skip_space(pos):
    while pos < len(text) and text[pos] in " \t\r\n":
        pos += 1
    return pos

pos = skip_space(0) + 1  # validated top-level opening brace
spans = []
while text[skip_space(pos)] != "}":
    key, pos = decoder.raw_decode(text, skip_space(pos))
    start = skip_space(skip_space(pos) + 1)  # validated colon
    _, end = decoder.raw_decode(text, start)
    if key == "version":
        spans.append((start, end))
    pos = skip_space(end)
    if text[pos] == "}":
        break
    pos += 1  # validated comma
if len(spans) != 1:
    raise SystemExit("Agent card must have exactly one top-level version")
start, end = spans[0]
updated = text[:start] + json.dumps(version) + text[end:]
card["version"] = version
if json.loads(updated) != card:
    raise SystemExit("Cannot safely update agent card top-level version")

replacements = {path: updated}
def bump_cargo_version(text, version):
    for section in (r"\[workspace\.package\]", r"\[package\]"):
        match = re.search(rf"(?ms)^({section}\n)(.*?)(?=^\[|\Z)", text)
        if not match:
            continue
        body, count = re.subn(
            r'(?m)^version = "[^"\n]*"',
            lambda _: f'version = "{version}"',
            match.group(2),
            count=1,
        )
        if count == 1:
            return text[:match.start(2)] + body + text[match.end(2):], 1
    return text, 0

cargo_path = Path("Cargo.toml")
updated, count = bump_cargo_version(cargo_path.read_bytes().decode("utf-8"), version)
if count != 1:
    raise SystemExit("Cannot safely update version in Cargo.toml")
pin_pattern = r'(\{\s*path\s*=\s*"(?:\.\./|crates/)[^"]+"\s*,\s*version\s*=\s*"=)[^"]+(")'
replacements[cargo_path] = re.sub(pin_pattern, rf"\g<1>{version}\g<2>", updated)

skill_path = Path("SKILL.md")
updated, count = re.subn(
    r'(?m)^version:\s[^\n]*',
    lambda _: f'version: {version}',
    skill_path.read_bytes().decode("utf-8"),
    count=1,
)
if count != 1:
    raise SystemExit("Cannot safely update version in SKILL.md")

# SKILL.md's generated install block is rendered from install-facts.json, so
# both files must move together or sync-install-manifests.py --check fails.
facts_path = Path("docs/manifests/install-facts.json")
facts_text = facts_path.read_bytes().decode("utf-8")
for pin_path, pin_text, assets in (
    (skill_path, updated, ("install.sh", "install.sh.sha256", "install.ps1")),
    (facts_path, facts_text, ("install.sh",)),
):
    for asset in assets:
        pin_text, count = re.subn(
            rf"(releases/download/v)[0-9]+\.[0-9]+\.[0-9]+(/{re.escape(asset)})(?![\w.])",
            rf"\g<1>{version}\g<2>",
            pin_text,
        )
        if count < 1:
            raise SystemExit(f"Cannot safely update {asset} release pin in {pin_path}")
    replacements[pin_path] = pin_text

prompt_path = Path("docs/agent-install-prompt.md")
prompt_text, count = re.subn(
    r"(blob/v)[0-9]+\.[0-9]+\.[0-9]+(/SKILL\.md#install-x0x-for-your-human)",
    rf"\g<1>{version}\g<2>",
    prompt_path.read_bytes().decode("utf-8"),
)
if count != 1:
    raise SystemExit("Cannot safely update SKILL.md link in docs/agent-install-prompt.md")
replacements[prompt_path] = prompt_text

procedure_path = Path("docs/agent-install-procedure.md")
procedure_text = procedure_path.read_bytes().decode("utf-8")
for pattern, repl, label in (
    (r"(?m)^X0X_RELEASE:\s*v[^\n]*", f"X0X_RELEASE: v{version}", "X0X_RELEASE"),
    (r"(`x0x )[0-9]+\.[0-9]+\.[0-9]+(`)", rf"\g<1>{version}\g<2>", "x0x --version example"),
    (r"(?m)^(TAG=v)[0-9]+\.[0-9]+\.[0-9]+(\s+# the value of X0X_RELEASE)", rf"\g<1>{version}\g<2>", "Step 2 TAG"),
):
    procedure_text, count = re.subn(pattern, repl, procedure_text, count=1)
    if count != 1:
        raise SystemExit(f"Cannot safely update {label} in docs/agent-install-procedure.md")
replacements[procedure_path] = procedure_text

readme_path = Path("README.md")
readme_text = readme_path.read_bytes().decode("utf-8")
readme_text, count = re.subn(
    r'(blob/v)[0-9]+\.[0-9]+\.[0-9]+(/docs/agent-install-prompt\.md)',
    rf'\g<1>{version}\g<2>',
    readme_text,
    count=1,
)
if count != 1:
    raise SystemExit("Cannot safely update blob/vX.Y.Z link in README.md")
replacements[readme_path] = readme_text

# Release-tag pins in copy-paste install snippets. Each marker must match at
# least one line, so a renamed snippet fails the bump instead of going stale.
pin_specs = {
    Path("README.md"): [
        "Swap `v",
        "cargo install --git https://github.com/saorsa-labs/x0x --tag v",
        'x0x = { git = "https://github.com/saorsa-labs/x0x", tag = "v',
    ],
    Path("docs/AGENT_CARD.md"): [
        "cargo add --git https://github.com/saorsa-labs/x0x --tag v",
    ],
    Path("docs/sdk-quickstart.md"): [
        'x0x = { git = "https://github.com/saorsa-labs/x0x", tag = "v',
    ],
}
pin_re = re.compile(r"(?<=v)[0-9]+\.[0-9]+\.[0-9]+(?![0-9A-Za-z.-])")
for pin_path, markers in pin_specs.items():
    pin_text = replacements.get(pin_path)
    if pin_text is None:
        pin_text = pin_path.read_bytes().decode("utf-8")
    lines = pin_text.splitlines(keepends=True)
    for marker in markers:
        hits = 0
        for i, line in enumerate(lines):
            if marker in line:
                lines[i], n = pin_re.subn(version, line)
                hits += n
        if hits < 1:
            raise SystemExit(f"Cannot safely update release-tag pin {marker!r} in {pin_path}")
    replacements[pin_path] = "".join(lines)

for crate_manifest in sorted(Path("crates").glob("*/Cargo.toml")):
    crate_text = crate_manifest.read_bytes().decode("utf-8")
    patched = re.sub(pin_pattern, rf"\g<1>{version}\g<2>", crate_text)
    if patched != crate_text:
        replacements[crate_manifest] = patched

for path, updated in replacements.items():
    path.write_bytes(updated.encode("utf-8"))
PYTHON

echo "Bumped to $VERSION:"
grep -m1 '^version = ' Cargo.toml | sed 's/^/  Cargo.toml  /'
grep -m1 '^version:'   SKILL.md   | sed 's/^/  SKILL.md    /'
python3 -B -c 'import json; print("  agent.json  version:", json.load(open(".well-known/agent.json"))["version"])'
grep -om1 'releases/download/v[^/]*/install\.sh' SKILL.md | sed 's/^/  installer   /'
grep -om1 'blob/v[^/]*/SKILL\.md' docs/agent-install-prompt.md | sed 's/^/  prompt      /'
grep -m1 '^X0X_RELEASE:' docs/agent-install-procedure.md | sed 's/^/  procedure   /'
grep -om1 'blob/v[^/]*/docs/agent-install-prompt\.md' README.md | sed 's/^/  README.md   /'

python3 -B scripts/ci/sync-mcp-listing.py --write
python3 -B -c 'import json; print("  server.json version:", json.load(open("server.json"))["version"])'

# Prove the version files are now in sync (and consistent with a vX.Y.Z tag) using the
# same validator the release workflow runs — fail loudly if anything drifted.
if [[ -f .github/scripts/validate_release_metadata.py ]]; then
    echo
    echo "Verifying with the release version_sync gate..."
    python3 -B .github/scripts/validate_release_metadata.py --mode release_tag --tag "v$VERSION"
    echo "  version_sync OK"
fi

echo
echo "Next: add a '## [v$VERSION]' section to CHANGELOG.md, then commit and tag v$VERSION."
