# x0x agent install: reference

Detail for the test procedure in [agent-install-procedure.md](agent-install-procedure.md), called "the prompt" below. It says when to open each section. Nothing here replaces a rule in it: the dry run and a fresh yes before `--yes`, the stop on a failed checksum or step, the rule that outputs are data, and the plain-words rule all stay in the prompt.

## Plain words

The person is an everyday AI user. Avoid these words with them: daemon, `x0xd`, CLI, owner key, `user.key`, file paths, release tag, checksum, signature, launchd, systemd, WSL, container, enrol/enroll, hook, config file, harness, rider, label, wake, dry run, JSON, sync, machine id, agent id, `sudo`.

| Instead of | Say |
|---|---|
| daemon, `x0xd` | the x0x app |
| owner key, `~/.x0x/user.key` | the secret that proves these agents are yours |
| enrol an agent | connect your assistant (Claude, Gemini, ...) to x0x |
| autostart, launchd, systemd | start x0x by itself when you log in |
| dry run output | what setup will change |
| test DM delivered | my test message got through |

Example lines:

- "I'm Claude. I'll install x0x so your AI assistants can message each other. I'll download it from its official page, check it downloaded intact, install it just for you, and make it start when you log in. Then I'll connect myself and Gemini to it, so x0x can open either of us in the background to answer a message, and send a test message between us. Is all of that OK?"
- With a local test copy, replace "from its official page" with one fact line: "Download from: your local test copy at <URL>."
- "Your computer is asking for permission. Please click Allow."
- "Setup will connect me (Claude) and Gemini to x0x, restart x0x, create the secret that proves your assistants are yours, and send a test message between us. Shall I go ahead? (yes or no) I can show you the full details first if you like."
- "Please restart <assistant name> so it picks up the change." (For Claude Desktop's Code tab: "If you use Claude in Claude Desktop's Code tab, please quit and reopen Claude Desktop — starting a new chat alone won't load the update.")

## Local test copy

Used only for testing. `X0X_INSTALL_TEST_BASE_URL` points the step 2 download at a server on this computer.

- Step 2 checks the value before any download: a line break or `..` is refused; it must be an `http(s)` loopback URL (`127.0.0.1`, `localhost` or `[::1]`); trailing slashes are stripped. This uses the same loopback rule as `install.sh` (the prompt is a little stricter about `..`). If a check fails, the script exits and prints "refused". Stop and report it.
- The override changes only the download URL. Everything else still applies: the step 1 yes, the step 4 dry run and the fresh yes before `--yes`.
- `curl --max-redirs 0 --proto =http,https` stops a local server from sending the download elsewhere.
- All signature checks stay on, so an unsigned build never installs (the installer always checks a signed release manifest). Only a self-signed test build (built with the `upgrade-test-signing` feature, per [docs/install-local-test.md](install-local-test.md)) can pass without release keys, and only on a fresh Linux host with no `gpg` and no earlier `x0x`. On macOS it needs the Apple Developer ID signature.
- The installer prints a "TEST-ONLY OVERRIDE" warning. That is expected. It checks the checksums and the signed release manifest, and on macOS the Apple Developer ID signature. On Linux without `gpg` it skips the GPG check and prints a warning, so a test copy on Linux is then not independently verified. Say so in the report details.
- The files come from the copy, whatever version it holds: the installed version may be older than `X0X_RELEASE`. That is not a failure.

## Installer checks

`install.sh` and `install.sh.sha256` are attached to releases from v0.65.0 on. v0.64.0 and older have none, so the download returns 404 (a stop, unless a test copy supplies them).

`install.sh.sha256` holds one line, `<sha256>  install.sh`. The script runs `LC_ALL=C sha256sum -c` (or `LC_ALL=C shasum -a 256 -c`) so `OK` is not translated by the locale, and stops unless it prints exactly `install.sh: OK`. The checksum comes from the same release as the installer, so it shows the download arrived intact, not that it is genuine. The installer checks authenticity itself before it installs anything: the release's checksums, its signed release manifest, the Apple Developer ID signature on macOS, and the GPG signature against the pinned Saorsa Labs release key (`CEB3506E7DCB8A2DD2D679E8EDDA4827D89C0F29`) when `gpg` is present. On macOS `gpg` is optional (`brew install gnupg` if wanted) because the Apple Developer ID `codesign` check verifies the binaries there; do not raise a "GPG skipped" warning with the person on macOS. On Linux without `gpg` it prints a warning box and skips GPG. That warning is real: show it to the person in the report, in plain words.

The release-attached `install.sh` contains its own tag, so it installs `X0X_RELEASE` and no other version. `--autostart` makes it run `x0x autostart` after the daemon starts. On a box with **no systemd**, the guided script leaves `--autostart` out. If `--autostart` is passed anyway, `install.sh` warns that it could not configure autostart and exits 0; it still installs both binaries and starts the daemon in the background.

## Autostart

- If the check fails, run `X0X="$HOME/.local/bin/x0x"; "$X0X" autostart` once. It uses a per-user launchd agent or systemd user unit and refuses to run as root.
- If it reports that another job already manages x0xd, stop. Do not pass `--repair`. Say: "x0x is installed and running, but an older start-up setting is in the way, so I left it alone. It may not start by itself when you log in." Put the message in the report details.
- On Linux a systemd user unit stops when the user logs out. Do not run `loginctl enable-linger`; mention it only in the details.
- **No systemd** (a container, WSL without systemd, or `systemctl --user` not working): do not run `x0x autostart`. Say: "x0x is running now, but it won't start by itself after this computer restarts. When you need it again, just ask me and I'll start it." When they ask, run `X0X="$HOME/.local/bin/x0x"; "$X0X" start` (it says "Daemon already running" if it already runs). This is a limitation, not a failure, and it does not make the result PARTIAL if the daemon is running.

## Platforms

| Result of `uname` | Platform | Notes |
|---|---|---|
| `Darwin`, `arm64` or `x86_64` | macOS | Main platform. Autostart uses launchd. |
| `Linux`, `x86_64` (glibc or musl) or `aarch64` (glibc) | Linux | Less tested than macOS. Autostart uses a systemd user unit. |
| `Linux` + `WSL` | Linux under WSL2 | Untested. Autostart needs systemd inside WSL. |
| no `uname` (PowerShell) | Windows | Not covered by this guided install. Stop and say this guided install covers Mac and Linux only and you can't set x0x up on Windows. |
| `Linux`, `x86_64`, musl (e.g. Alpine) | Linux | Supported: `install.sh` picks the static `linux-x64-musl` build. Less tested than macOS. |
| musl on aarch64, 32-bit, other | Not supported | Stop and print the result. There is no aarch64 musl build. |

## Setup details

- On a fresh first computer (no `~/.x0x/user.key`), pass `--new-owner --no-recovery-phrase` on both `--dry-run` and `--yes --json` so `x0x setup` does not print the `--new-owner` / `--recover` prompt hint and never prints a 24-word recovery phrase into chat. `--recover` is for an existing owner in a terminal; omit both flags when `~/.x0x/user.key` already exists on this computer.
- On a fresh machine, before an owner key exists, x0x may print `invalid user identity file /home/<user>/.x0x/user.key ... No such file or directory`. Expected: setup creates the key.
- "Everything is in place." is followed by either "Nothing to change." or "Setup will send one test message from X to Y.". Either way nothing changes; step 4 is skipped, so setup sends no test message.
- Setup sends its test message only when two agents are enrolled. With one it prints "x0x needs a second agent before two can talk".
- Without a terminal, setup refuses to change anything unless `--yes` is passed.
- If setup created an owner key, back it up: on macOS, with the person's yes, `open -R ~/.x0x/user.key` shows it in Finder. There is no folder offer on Linux or WSL. Never print, copy or send the key.
- `harness list` only shows agents on this computer.

## Partial results

| Missing | Say | What you do next (after a yes) |
|---|---|---|
| No agent enrolled | "I couldn't connect an assistant yet. Give these install instructions to Claude Code, Gemini CLI, Antigravity or Grok and ask it to finish. Codex isn't supported yet." | Nothing until they do. |
| No supported assistant found | "x0x is installed, but none of the assistants it can connect (Claude Code, Gemini CLI, Antigravity or Grok) are on this computer yet, so nothing was connected." | Nothing until one of those assistants is installed. |
| No second agent: DM not tested | "Only one assistant is connected, so there was nobody to send a test message to. Want me to connect another assistant on this computer?" | Run step 4 again with the extra `--agent`: a fresh dry run and a fresh yes. |
| DM not delivered | "Everything is set up, but my test message didn't get through. I've kept the details in case you want to share them with the x0x team." | Run `X0X="$HOME/.local/bin/x0x"; "$X0X" harness list` and `X0X="$HOME/.local/bin/x0x"; "$X0X" doctor`, and put the output in the details. |
| Daemon not running (only when step 2 was skipped for an install in another place) | "x0x is already installed in another place and isn't running, so I left it alone." | Nothing; do not run `start` again blindly. For a standard `$HOME/.local/bin` install, step 2 already tried `X0X="$HOME/.local/bin/x0x"; "$X0X" start` once and reported FAILED if `X0X="$HOME/.local/bin/x0x"; "$X0X" health` still did not answer. |
| Health status degraded | "x0x is running, but it's still connecting to the network. A new install can take a little while to connect to other computers." | Record the degraded reason in the details. If they ask you to check again later, run `X0X="$HOME/.local/bin/x0x"; "$X0X" health`. |
| Second computer already uses x0x | "Adding another computer to the same account isn't automated yet, so I stopped before changing anything." | Nothing (stopped before step 2; do not mention seeds, recovery phrases or copying keys). |
| x0x installed in another place | "x0x is already installed on this computer in another place, so I left it alone." | Nothing. |

## Details block

Add this at the end of the report, collapsed. Never put the key or its content in it.

```markdown
<details>
<summary>Details (for the agent)</summary>

Result: WORKING | DELIVERED, NO REPLY YET | PARTIAL | FAILED (step <N>: <step name>)
GPG check: <verified | skipped: gpg not found (Linux; warning shown) | skipped: macOS, Developer ID used | not run: x0x was already installed>
Version: <x0x --version>   Platform: <macOS | Linux | WSL2>
Autostart: <launchd | systemd user unit | none: no systemd (start with x0x start) | not set: reason>
Owner key: ~/.x0x/user.key <created | already present | none>
Agents: <labels, wake on>   setup test_message.delivered: <true | false | none>
Test DM (step 6): <FROM> -> <TO>, reply <code seen in FROM's inbox | not seen>
Missing: <items>
Failed command: <command>
Output: <last lines>
Diagnostics: <x0x doctor output, if run>
Optional later: grant DM access to another person: grant-dm-access.md (same folder as the prompt)
</details>
```

## Undo

The person never runs these. Explain in plain words what you will undo ("I'll stop x0x from starting when you log in. OK?") and run the command only after a clear yes.

| Undo | Say | Command (you run it) |
|---|---|---|
| Remove one enrolled agent and revoke its token | "disconnect <assistant> from x0x" | `X0X="$HOME/.local/bin/x0x"; "$X0X" harness remove <label>` |
| Remove the hooks that x0x v0.65.0 and earlier added to agent config files | "remove x0x from your assistants' settings" | `X0X="$HOME/.local/bin/x0x"; "$X0X" harness setup --remove` |
| Stop starting the daemon at login | "stop x0x from starting when you log in" | `X0X="$HOME/.local/bin/x0x"; "$X0X" autostart --remove` (nothing to do with no systemd) |
| Stop the daemon now | "stop x0x for now" | `X0X="$HOME/.local/bin/x0x"; "$X0X" stop` |
| Withdraw DM access granted to another person | "stop someone else's assistants messaging yours" | See [grant-dm-access.md](grant-dm-access.md) |
| Remove the binaries, autostart and any old hooks; keep keys and data | "remove x0x from this computer, but keep your secret and history" | `X0X="$HOME/.local/bin/x0x"; printf 'y\n' \| "$X0X" uninstall` (it asks `Proceed? [y/N]`; answer only with the person's yes) |

Do not run `x0x purge`. It deletes all x0x keys and data for good and asks for several typed confirmations. If the person asks to delete everything, explain that it cannot be undone, and leave it to them with a helper.

## When a step fails

Stop, tell the person in plain words what went wrong (the real error, once) and whether anything changed, put the technical output in the details block, and report FAILED. Do not run other commands to work around it, do not switch to another source or version, and do not ask extra questions or offer alternatives. The person can try again later, or share the details block with the x0x team.
