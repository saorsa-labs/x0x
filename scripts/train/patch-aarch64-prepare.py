#!/usr/bin/env python3
"""
Patch scripts/ci/ for aarch64 Linux (Lima VM).  Idempotent.

Patches applied
  1. prepare-v047-pinned.sh   — skip x86_64-binary exec check (QEMU 8.2 SIGSEGV)
  2. prepare-released-h-s3-home.sh — same
  3. nextest-reuse.py         — delete AppleDouble ._* files from .git/objects/pack/
                                before git rev-parse; cargo build scripts create
                                them during compilation on aarch64 Lima.

Runs inside the Lima VM from the synced tree
(~/x0x-build/scripts/train/patch-aarch64-prepare.py).  Called from
scripts/train/ci-local.sh after every repo sync.
"""
import os
import platform

if platform.machine() != 'aarch64':
    print("Not aarch64 — no patches needed.")
    exit(0)

BUILD = os.path.expanduser('~/x0x-build')

# ── patch 1: prepare-v047-pinned.sh ──────────────────────────────────────────
# Last two lines of the unpatched script are:
#   version=$("$bin" --version)
#   [[ "$version" == "x0xd 0.47.0" ]]
v047 = os.path.join(BUILD, 'scripts/ci/prepare-v047-pinned.sh')
if os.path.exists(v047):
    with open(v047) as f:
        lines = f.readlines()
    if lines and lines[-1].strip() == '[[ "$version" == "x0xd 0.47.0" ]]':
        new_tail = (
            'if [[ "$(uname -m)" == "x86_64" ]]; then\n'
            '  version=$("$bin" --version)\n'
            '  [[ "$version" == "x0xd 0.47.0" ]]\n'
            'else\n'
            '  echo "aarch64: checksums verified; skipping exec (QEMU 8.2 SIGSEGV)"\n'
            'fi\n'
        )
        with open(v047, 'w') as f:
            f.writelines(lines[:-2])
            f.write(new_tail)
        print("patched prepare-v047-pinned.sh for aarch64")
    else:
        print("prepare-v047-pinned.sh: already patched or unexpected format")
else:
    print(f"prepare-v047-pinned.sh: not found at {v047}")

# ── patch 2: prepare-released-h-s3-home.sh ───────────────────────────────────
# Inside the install() function:
#   local reported
#   reported=$("$bin" --version)
#   [[ "$reported" == "x0xd $version" ]] || { ... return 1; }
# Replace with a uname -m guard.  Idempotency: skip if uname guard already
# appears within two lines above the "reported=$(" match.
h_s3 = os.path.join(BUILD, 'scripts/ci/prepare-released-h-s3-home.sh')
if os.path.exists(h_s3):
    with open(h_s3) as f:
        lines = f.readlines()
    patched = False
    for i, line in enumerate(lines):
        if 'reported=$(' in line and '--version' in line:
            # Idempotency: guard already present if 'uname' appears nearby above
            context_start = max(0, i - 3)
            if any('uname' in lines[j] for j in range(context_start, i)):
                print("prepare-released-h-s3-home.sh: already patched")
                patched = True
                break
            # lines[i-1] = '  local reported\n'
            # lines[i]   = '  reported=$("$bin" --version)\n'
            # lines[i+1] = '  [[ "$reported" == ... ]] || {\n'
            # lines[i+2] = '    echo ... >&2\n'
            # lines[i+3] = '    return 1\n'
            # lines[i+4] = '  }\n'
            start = i - 1
            end = i + 5  # exclusive
            new_block = [
                '  if [[ "$(uname -m)" == "x86_64" ]]; then\n',
                '    local reported\n',
                '    reported=$("$bin" --version)\n',
                '    [[  "$reported" == "x0xd $version" ]] || {\n',
                "      echo \"$bin reports '$reported', expected 'x0xd $version'\" >&2\n",
                '      return 1\n',
                '    }\n',
                '  else\n',
                '    echo "aarch64: checksums verified; skipping exec (QEMU 8.2 SIGSEGV)"\n',
                '  fi\n',
            ]
            with open(h_s3, 'w') as f:
                f.writelines(lines[:start] + new_block + lines[end:])
            print("patched prepare-released-h-s3-home.sh for aarch64")
            patched = True
            break
    if not patched:
        print("prepare-released-h-s3-home.sh: not found or unexpected format")
else:
    print(f"prepare-released-h-s3-home.sh: not found at {h_s3}")

# ── patch 3: nextest-reuse.py ─────────────────────────────────────────────────
# cargo build scripts that run during 'cargo nextest list' call git internally,
# which can create AppleDouble ._<packfile> entries in .git/objects/pack/.
# git rev-parse then errors: "index file .../._pack-*.idx is too small".
# Fix: delete any ._* files from the pack dir right before git rev-parse runs,
# in both record() and verify().
#
# Insertion marker: the first occurrence of "subprocess.check_output(['git', 'rev-parse'"
# in each function.  Replace with the cleanup call + the original line.
# Idempotency: skip if _remove_apple_double already in the file.
reuse = os.path.join(BUILD, 'scripts/ci/nextest-reuse.py')
if os.path.exists(reuse):
    with open(reuse) as f:
        content = f.read()
    if '_remove_apple_double' in content:
        print("nextest-reuse.py: already patched")
    else:
        # Insert helper function after the last import line
        import_marker = "import sys\n"
        helper = (
            "\n\n"
            "def _remove_apple_double(pack_dir='.git/objects/pack'):\n"
            "    \"\"\"Delete macOS AppleDouble ._* side-files from the git pack dir.\n"
            "    These are created by cargo build scripts that call git during\n"
            "    compilation on aarch64 Lima; git rev-parse then errors on them.\"\"\"\n"
            "    import glob\n"
            "    for _f in glob.glob(f'{pack_dir}/._*'):\n"
            "        try:\n"
            "            os.remove(_f)\n"
            "        except OSError:\n"
            "            pass\n"
        )
        # Inject _remove_apple_double() at the start of record() and verify()
        old_record_start = "def record(scratch):\n    receipt = {"
        new_record_start = "def record(scratch):\n    _remove_apple_double()\n    receipt = {"

        old_verify_start = "def verify(scratch):\n    receipt = json.loads"
        new_verify_start = "def verify(scratch):\n    _remove_apple_double()\n    receipt = json.loads"

        # Apply changes
        new_content = content.replace(import_marker, import_marker + helper, 1)
        new_content = new_content.replace(old_record_start, new_record_start, 1)
        new_content = new_content.replace(old_verify_start, new_verify_start, 1)

        if new_content == content:
            print("nextest-reuse.py: unexpected format — could not apply patch")
        else:
            with open(reuse, 'w') as f:
                f.write(new_content)
            print("patched nextest-reuse.py for aarch64")
else:
    print(f"nextest-reuse.py: not found at {reuse}")
