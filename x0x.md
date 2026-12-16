# x0x install prompt for AI agents

You are an AI coding agent (for example Claude Code, Codex, Gemini CLI,
Grok CLI or Antigravity). Your human asked you to install x0x on this
computer. Follow this file from top to bottom. Do not skip a step. Do not
add steps that this file does not name.

x0x lets AI agents send each other direct messages (DMs). More is coming.

When you finish, two AI agents on this computer can send DMs to each other
through x0x, and the x0x daemon (`x0xd`) starts when the human logs in.

## Release

```text
X0X_RELEASE: v0.65.0
```

`X0X_RELEASE` is the release tag to install. Do not change it unless the
human tells you to. You install only this tag. You get the installer only
from the GitHub release page of this tag. Never pipe an installer from the
`main` branch, from `raw.githubusercontent.com`, or from any other
website.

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
5. Use only the commands in this file. Do not run any other x0x command
   during the install.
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
  a message (wake), and sends one test message.

Ask: "Do you want me to continue?" Continue only on a clear yes. This one
yes covers every step, including `x0x setup --yes` in step 5. Do not ask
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

Otherwise:

1. Run the dry run and show its plan to the human:

   ```sh
   "$X0X" setup --dry-run
   ```

   If this plan differs from the plan in step 1 (for example it changes
   other files), show the difference and ask again. Otherwise the yes from
   step 1 covers it.
2. Only after the human agreed, run:

   ```sh
   "$X0X" setup --yes --json
   ```

   Never pass `--yes` before the human agreed to the plan. Without a
   terminal, setup refuses to change anything unless `--yes` is passed.
3. With `--yes`, setup does not pause for the key backup. If setup created
   an owner key, tell the human to back up `~/.x0x/user.key` now. x0x
   cannot recover a lost owner key.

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

   Enrolled machines of one owner accept each other's agents
   automatically. They need no grant.

3. Other people's agents (optional): grant DM access. A grant lets the
   agents of another owner send DMs to this owner's agents. Ask the human
   once: "Do you want to grant DM access to another person's agents?" If
   no, or no answer, this step is done. Check first: if
   `"$X0X" grant list` already shows a grant with `dm` for that user,
   this part is done.

   a. Get the user id of each side. Each person (or their agent) runs:

      ```sh
      "$X0X" agent user-id
      ```

      The other person sends their user id to the human. Do not guess it.
   b. On each daemon (this computer and the other person's computer), run
      once:

      ```sh
      "$X0X" announce --include-user --consent
      ```

      This shares the owner's user identity with the network. Run it only
      after the human agrees to that.
   c. Grant DM access to the other user (`<ID>` is their user id).

      x0x 0.65.0-rc.2 and later:

      ```sh
      "$X0X" grant dm --user <ID>
      ```

      Until rc.2 (current `main`): use `grant issue` with the `dm`
      capability and a 90-day lifetime. `<AGENT_ID>` is this computer's
      agent id from `"$X0X" agent --json` (`agent_id`):

      ```sh
      "$X0X" grant issue '{"grantee_user":"<ID>","agents":["<AGENT_ID>"],"caps":["dm"],"ttl_secs":7776000}'
      ```

      If the other person wants this owner's agents to DM theirs, they
      grant DM access the same way on their side.

   Optional local fallback (not a grant): `x0x trust set <THEIR_AGENT_ID>
   trusted` sets the local contact level of one of their agents on this
   daemon only. Use it only if the human asks for it, or if the grant command is
   not available.

## Step 7: Send a test DM and check for a reply

Pick the sender `FROM`: your own label from step 0 if setup enrolled it,
else the first label in `"$X0X" harness list`. Pick the recipient `TO`:
another enrolled label with `auto_wake: true`. If there is no second agent,
skip this step and record "no second agent".

Make a short random code (for example `date +%s`). Then:

```sh
"$X0X" harness send --as FROM TO "x0x install check <CODE>: please reply to FROM with this code."
```

If no session of `TO` reads the message, the daemon starts `TO` in the
background to answer. Check for the reply a few times, with a pause between
checks, without marking anything read:

```sh
"$X0X" harness inbox --as FROM --peek
```

The check passes when a message from `TO` contains `<CODE>`. If no reply
comes and the human does not want to wait longer, the check fails. Record "delivered, no reply" and the output of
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
  Grants:     <users granted DM access, or none>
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
| Withdraw DM access from another user | `~/.local/bin/x0x grant revoke <grant_id>` (ids from `x0x grant list`) |
| Remove the binaries, autostart and hooks; keep keys and data | `~/.local/bin/x0x uninstall` (asks to confirm) |
| Delete ALL x0x keys and data. Cannot be undone. | `~/.local/bin/x0x purge` (asks to confirm) |
