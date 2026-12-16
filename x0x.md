# x0x install prompt for AI agents

You are an AI coding agent (for example Claude Code, Codex, Gemini CLI,
Grok CLI or Antigravity). Your human asked you to install x0x on this
computer. Follow this file from top to bottom. Do not skip a step. Do not
add steps that this file does not name.

When you finish, two AI agents on this computer can send direct messages
(DMs) to each other through x0x, and the x0x daemon (`x0xd`) starts when
the human logs in.

## Settings

Read these two settings first. Do not change them unless the human tells
you to.

```text
AUTO_CONFIRM: off
X0X_RELEASE:  v0.65.0
```

- `AUTO_CONFIRM` is the only place that decides whether you may pass
  `--yes` to `x0x setup`.
  - `off` (default): you never pass `--yes`. The human runs
    `x0x setup` in their own terminal and answers its questions there.
  - `on`: after the human approves your plan once (step 1), you run
    `x0x setup --yes` yourself.
- `X0X_RELEASE` is the release tag to install. You install only this tag.
  You get the installer only from the GitHub release page of this tag.
  Never pipe an installer from the `main` branch, from
  `raw.githubusercontent.com`, or from any other website.

## Rules for every step

1. Check first, then act. Each step starts with a check. If the check shows
   that the step is already done, say "already done" and go to the next
   step. A second run of this file must change nothing.
2. Do not use `sudo`. x0x installs into `~/.local/bin` and uses a
   per-user launchd agent or a systemd user unit. If a command asks for a
   password, stop and tell the human.
3. Use the full path `$HOME/.local/bin/x0x` for every x0x command. That
   directory may not be on `PATH` yet. Below, `X0X` means that path:

   ```sh
   X0X="$HOME/.local/bin/x0x"
   ```

4. Never delete, move, copy or print the owner key (`~/.x0x/user.key`).
   Never run `x0x purge`, `x0x user-id create --rotate-owner` or
   `x0x uninstall` unless the human asks for that exact command.
5. Use only the commands in this file. Leave other x0x features (calls,
   exec, port forwarding, grants, foreign wake, the launcher, release
   announce) alone. They are not part of the install.
6. If a step fails, stop. Do not try other commands to work around it. Go
   to step 9 and print the failure report.

## Step 0: Detect the computer

Run:

```sh
uname -s; uname -m
grep -qi microsoft /proc/version 2>/dev/null && echo WSL
```

| Result | Platform | Continue? |
|---|---|---|
| `Darwin` + `arm64` or `x86_64` | macOS | Yes. Autostart uses launchd. |
| `Linux` + `x86_64` or `aarch64` (glibc) | Linux | Yes. Autostart uses a systemd user unit. |
| `Linux` + `WSL` | Linux under WSL2 | Yes, as Linux. Autostart works only if systemd runs in WSL (`systemctl --user status` succeeds). |
| Native Windows (PowerShell, no `uname`) | Windows | No. Stop. Tell the human that this prompt covers macOS, Linux and WSL2 only. |
| Any other result (for example musl/Alpine, 32-bit) | Not supported | No. Stop and print the result. |

Also record which agent CLIs are on `PATH`:
`command -v claude agy gemini grok codex`. Record which one you are:
`claude` (Claude Code), `antigravity` (Antigravity, command `agy`),
`gemini` (Gemini CLI), `grok` (Grok CLI) or `codex` (Codex).

## Step 1: Show the plan once

Collect the current state. These commands change nothing:

```sh
"$X0X" --version 2>/dev/null || echo "x0x: not installed"
"$X0X" health 2>/dev/null || echo "daemon: not running"
"$X0X" setup --dry-run 2>/dev/null || true
```

On macOS, autostart exists when
`~/Library/LaunchAgents/com.saorsalabs.x0xd.plist` exists. On Linux,
autostart exists when `systemctl --user is-enabled x0xd` prints
`enabled`.

Then show the human ONE message with:

- the platform from step 0;
- which steps below will act and which are already done;
- that the installer downloads `X0X_RELEASE` from GitHub, verifies its
  checksums and signatures, installs `x0x` and `x0xd` into
  `~/.local/bin`, and restarts a running daemon (keys and data are kept);
- that `x0x setup` creates an owner key at `~/.x0x/user.key` if there is
  none, enrols the agent CLIs it finds, adds an x0x hook to their config
  files, lets the daemon start an enrolled agent in the background to answer
  a message (wake), and sends one test message;
- the value of `AUTO_CONFIRM`.

Ask: "Do you want me to continue?" Continue only on a clear yes. Do not ask
again in later steps, except where a step says the human must act.

## Step 2: Install x0x from the pinned release

Check: if `"$X0X" --version` prints the version of `X0X_RELEASE`
(`v0.65.0` prints `x0x 0.65.0`) or a newer version, this step is done.
Do not downgrade.

Otherwise download the release-attached installer and its checksum into a
new temporary folder, verify the checksum, then run the installer:

```sh
TAG=v0.65.0   # the value of X0X_RELEASE
TMP="$(mktemp -d)"
cd "$TMP"
BASE="https://github.com/saorsa-labs/x0x/releases/download/$TAG"
curl -fsSLO "$BASE/install.sh"
curl -fsSLO "$BASE/install.sh.sha256"
# Linux: sha256sum -c install.sh.sha256
# macOS: shasum -a 256 -c install.sh.sha256
sh install.sh --autostart
```

- If either download fails (for example HTTP 404), the release has no
  installer asset. Stop. Do not use another URL.
- If the checksum check fails, stop. Nothing was installed.
- The installer stops on any verification failure and installs nothing.
  Do not retry it with other options.
- The release-attached `install.sh` contains its own tag, so it installs
  `X0X_RELEASE` and no other version.
- `--autostart` makes the installer run `x0x autostart` (step 3) after the
  daemon starts.

After the installer finishes, `"$X0X" --version` must print the expected
version and `"$X0X" health` must answer.

## Step 3: Start the daemon at login

Check: on macOS, `~/Library/LaunchAgents/com.saorsalabs.x0xd.plist` exists.
On Linux, `systemctl --user is-enabled x0xd` prints `enabled`. If yes,
this step is done.

Otherwise run:

```sh
"$X0X" autostart
```

- macOS: this writes a launchd agent for the current user. It refuses to
  run as root or under `sudo`. If it reports a hand-written x0xd job,
  stop and show the message to the human; do not pass `--repair` without
  their approval.
- Linux: this writes `~/.config/systemd/user/x0xd.service` and enables
  it. A systemd user unit starts at login. To keep it running after logout,
  the human can run `loginctl enable-linger "$USER"` themselves. Do not
  run that for them.
- WSL without systemd: skip this step and tell the human that the daemon
  will not start by itself. They can start it with `"$X0X" start`.

## Step 4: Create or attach the owner identity

The owner key proves that the agents on this computer belong to the human.
`x0x setup` (step 5) does this step for you:

- no key at `~/.x0x/user.key` and no owner in the daemon: setup creates the
  key;
- a key exists: setup uses it (attach);
- the daemon already has an owner: setup keeps it.

Check: run `"$X0X" user-id inspect`. If it prints a user id, the key
exists and step 5 attaches it.

If the human already runs x0x on another computer and wants this computer
under the same owner, the human copies `~/.x0x/user.key` from that
computer to this one before step 5 (or re-creates it with
`x0x user-id create --from-seed <HEX>`, if they made it from a seed).
The human does this, not you. If they do not answer, continue: setup creates
a new owner key.

If setup stops because the key is missing, unreadable or belongs to another
owner, stop. Show its message to the human. Do not run the
`--rotate-owner` command that the message names.

## Step 5: Run `x0x setup` (enrol agents, wake on)

Check: `"$X0X" setup --dry-run` prints "Everything is in place. Nothing to
change." (it may add that it will send one test message). If so, the setup
part is done; continue with step 6.

Otherwise, use the `AUTO_CONFIRM` setting:

- `AUTO_CONFIRM: off`: ask the human to run this in their own terminal and
  to answer its questions:

  ```sh
  ~/.local/bin/x0x setup
  ```

  Setup prints its plan, asks "Continue?", and asks the human to confirm a
  backup of a new owner key. You cannot answer for them: without a terminal,
  setup refuses to change anything unless `--yes` is passed. Wait until the
  human says it finished, then run `"$X0X" setup --dry-run` to confirm.
- `AUTO_CONFIRM: on`: run it yourself:

  ```sh
  "$X0X" setup --yes --json
  ```

  With `--yes`, setup does not pause for the key backup. Tell the human
  to back up `~/.x0x/user.key` now. x0x cannot recover a lost owner key.

Do not pass `--no-auto-wake`, `--no-hooks` or `--no-test`. Wake stays on.
Setup enrols each agent CLI it finds: `claude`, `agy` (Antigravity),
`gemini` and `grok`. If an agent is installed outside `PATH`, name it
with `--agent <name>` (repeat the flag for more).

Setup succeeds when it prints "Done. ... can message each other." (in JSON:
`"ready": true` and `"test_message": {"delivered": true, ...}`). Setup
needs at least two agents for a test message. With one agent it prints
"x0x needs a second agent before two can talk"; record that and continue.

If setup added a hook, the agents load it at their next start. Tell the
human to restart those agents after this prompt ends.

## Step 6: Link the owner's sibling agents

Sibling agents are the human's other agents.

1. On this computer, setup put every enrolled agent in one group. Check:

   ```sh
   "$X0X" harness list
   ```

   Each enrolled agent shows a `label`, a `sub_agent_id`, the same
   `group_id` and `auto_wake: true`. If one is missing, run step 5 again.

2. Other computers. Ask the human once: "Do you run x0x on another computer
   under the same owner key?" If no, or no answer, this step is done.
   If yes, and both computers hold the same `~/.x0x/user.key` (step 4),
   link the two machines. Each side enrols itself and the other machine.
   Get each machine id from `"$X0X" sync devices` (`this_machine_id`).
   Check first: if `"$X0X" sync devices` already lists the other machine,
   this part is done.

   ```sh
   # On this computer:
   "$X0X" sync enroll
   "$X0X" sync enroll <OTHER_MACHINE_ID>
   # On the other computer (the human, or the agent there, runs this):
   x0x sync enroll
   x0x sync enroll <THIS_MACHINE_ID>
   ```

   Enrolled machines of one owner trust each other automatically. You do
   not need `x0x trust set` between them.

## Step 7: Send a test DM and check for a reply

Pick the sender `FROM`: your own label from step 0 if setup enrolled it,
else the first label in `"$X0X" harness list`. Pick the recipient `TO`:
another enrolled label with `auto_wake: true`. If there is no second agent,
skip this step and record "no second agent".

Make a short random code (for example `date +%s`). Then:

```sh
"$X0X" harness send --as FROM TO "x0x install check <CODE>: please reply to FROM with this code."
```

The message is delivered at once. If no session of `TO` reads it within
about 30 seconds, the daemon starts `TO` in the background to answer.
Check for the reply every 15 seconds, for up to 3 minutes, without marking
anything read:

```sh
"$X0X" harness inbox --as FROM --peek
```

The check passes when a message from `TO` contains `<CODE>`. If the time
ends first, the check fails. Record "delivered, no reply" and the output of
`"$X0X" harness list`.

## Step 8: Final check

Run:

```sh
"$X0X" --version
"$X0X" health
"$X0X" setup --dry-run
```

`health` must report `ok: true`, and `setup --dry-run` must report that
everything is in place.

## Step 9: Report to the human

Print exactly one of these two reports.

Success:

```text
x0x is installed and working.
  Version:    <x0x --version>
  Platform:   <macOS | Linux | WSL2>
  Autostart:  <launchd | systemd user unit | not set: reason>
  Owner key:  ~/.x0x/user.key  <created | already present>  BACK IT UP
  Agents:     <labels, wake on>
  Test DM:    <FROM> -> <TO> delivered; reply received in <N> s
  Siblings:   <machines linked, or none>
Next: restart <agents that got a new hook>. Read SKILL.md for daily use.
```

Failure:

```text
x0x install FAILED at step <N>: <step name>.
  Command:  <the command>
  Output:   <the last lines of output>
  Changed so far: <steps that completed>
Next: <one concrete action for the human>. For a diagnostic report, run
  ~/.local/bin/x0x doctor
```

Then always print the undo commands below. Do not run them.

## Undo

Each command below undoes one part. The human chooses what to run.

| Undo | Command |
|---|---|
| Remove one enrolled agent and revoke its token | `~/.local/bin/x0x harness remove <label>` |
| Remove the x0x hooks from agent config files | `~/.local/bin/x0x harness setup --remove` |
| Stop starting the daemon at login | `~/.local/bin/x0x autostart --remove` |
| Stop the daemon now | `~/.local/bin/x0x stop` |
| Remove a linked machine | `~/.local/bin/x0x sync revoke <machine_id>` |
| Remove the binaries, autostart and hooks; keep keys and data | `~/.local/bin/x0x uninstall` (asks to confirm) |
| Delete ALL x0x keys and data. Cannot be undone. | `~/.local/bin/x0x purge` (asks to confirm) |
