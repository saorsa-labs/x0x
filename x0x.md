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
   to step 8 and print the report.

## Step 0: Check the computer (read-only)

These checks change nothing and do not need x0x.

1. Platform. Run:

   ```sh
   uname -s; uname -m
   grep -qi microsoft /proc/version 2>/dev/null && echo WSL
   ```

   | Result | Platform | Continue? |
   |---|---|---|
   | `Darwin` + `arm64` or `x86_64` | macOS | Yes. Autostart uses launchd. |
   | `Linux` + `x86_64` or `aarch64` (glibc) | Linux | Yes. Autostart uses a systemd user unit. |
   | `Linux` + `WSL` | Linux under WSL2 | Yes, as Linux. Autostart needs systemd in WSL (part 5). |
   | Native Windows (PowerShell, no `uname`) | Windows | No. Stop. Tell the human that this prompt covers macOS, Linux and WSL2 only. |
   | Any other result (for example musl/Alpine, 32-bit) | Not supported | No. Stop and print the result. |

2. Existing install. Run:

   ```sh
   "$X0X" --version 2>/dev/null || echo "x0x: not installed"
   ```

   If x0x is installed, also run these. They change nothing:

   ```sh
   "$X0X" health 2>/dev/null || echo "daemon: not running"
   "$X0X" setup --dry-run --agent <YOUR_AGENT> 2>/dev/null || true
   ```

   (`<YOUR_AGENT>` comes from part 3. Add one `--agent` flag for
   each extra agent from part 4.)

3. Which agent you are. Identify the program that runs you from your own
   system prompt and identity. Do not decide it from the programs on
   `PATH`: a CLI on `PATH` is not proof that you are that program.
   For example, a model that runs in some other tool is not Claude Code just
   because `claude` is installed.

   | You are | Value for `x0x setup --agent` |
   |---|---|
   | Claude Code | `claude` |
   | Antigravity | `antigravity` |
   | Gemini CLI | `gemini` |
   | Grok CLI | `grok` |
   | Codex | none: `x0x setup --agent` does not support Codex yet |

   If you cannot tell for sure, or you are not in this table, ask the
   human: "Which program am I running in?" Do not guess. If the answer is
   Codex or a program that is not in the table, there is no
   `<YOUR_AGENT>`. Tell the human that setup cannot enrol you yet.

4. Other agent CLIs. Run `command -v claude agy gemini grok`. Each CLI
   that is found, other than your own, is an optional extra enrolment. You
   enrol an extra agent only if the human says yes to it in step 1. A test
   DM (step 6) needs two enrolled agents.

5. Service manager (Linux and WSL only; macOS always has launchd). Run:

   ```sh
   [ "$(cat /proc/1/comm 2>/dev/null)" = systemd ] && systemctl --user show-environment >/dev/null 2>&1 && echo "systemd: yes" || echo "systemd: no"
   ```

   "systemd: no" means `systemctl` is missing, PID 1 is not systemd,
   or `systemctl --user` does not work (for example in a container, or
   WSL without systemd). Record **no systemd**. On such a box the installer
   runs without `--autostart` (step 2), and the daemon does not start at
   login. This is a limitation, not a failure.

## Step 1: Show the plan once

Show the human ONE message with:

- the platform, the installed x0x version (or "not installed"), and which
  agent you are;
- which steps below will act and which are already done;
- that the installer downloads `X0X_RELEASE` from GitHub, verifies its
  checksums and signatures, installs `x0x` and `x0xd` into
  `~/.local/bin`, starts the daemon, sets it to start at login (on a box
  with **no systemd**: says that it will not start at login, and how to
  start it by hand), and restarts a running daemon (keys and data are
  kept);
- that `x0x setup` creates an owner key at `~/.x0x/user.key` if there
  is none, enrols you (and each extra agent the human picks), adds an x0x
  hook to each enrolled agent's config file, lets the daemon start an
  enrolled agent in the background to answer a message (wake), and sends
  one test message when two agents are enrolled;
- if x0x is already installed: the output of the `setup --dry-run` from
  step 0. It is the detail of this plan;
- the list of extra agent CLIs from step 0, part 4. Ask which of them to
  enrol. Default: none.

Ask: "Do you want me to continue?" Continue only on a clear yes. This one
yes covers every step. Step 4 asks again only if the setup dry run shows a
change that this plan did not name.

## Step 2: Install x0x from the pinned release

Check: if `"$X0X" --version` prints the version of `X0X_RELEASE`
(`v0.65.0` prints `x0x 0.65.0`) or a newer version, skip the download and the installer, and only do the
autostart check at the end of this step. Do not downgrade.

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
sh install.sh --autostart   # macOS, or Linux with systemd
sh install.sh               # no systemd (step 0, part 5): no autostart
```

Run only one of the two `sh install.sh` lines. On a box with **no
systemd**, `--autostart` fails (the installer exits 1 when
`x0x autostart` cannot use systemd), so leave it out. Without the
flag, the installer still installs both binaries and starts the daemon in
the background.

- If either download fails (for example HTTP 404), the release has no
  installer asset. Stop. Do not use another URL.
- If the checksum check fails, stop. Nothing was installed.
- The installer stops on any verification failure and installs nothing.
  Do not retry it with other options.
- The release-attached `install.sh` contains its own tag, so it installs
  `X0X_RELEASE` and no other version.
- `--autostart` makes the installer run `x0x autostart` after the daemon
  starts. Without it, the installer skips that and nothing else.

After the installer finishes, `"$X0X" --version` must print the expected
version and `"$X0X" health` must answer.

Then check that autostart is active. Skip this check on a box with **no
systemd** (see below). This check changes nothing:

- macOS: `~/Library/LaunchAgents/com.saorsalabs.x0xd.plist` exists.
- Linux: `systemctl --user is-enabled x0xd` prints `enabled`.

If the check fails, run `"$X0X" autostart` once. It uses a per-user
launchd agent or systemd user unit and refuses to run as root. If it
reports a hand-written x0xd job, stop and show the message to the human;
do not pass `--repair` without their approval. On Linux, to keep the daemon
running after logout, the human can run `loginctl enable-linger "$USER"`
themselves. Do not run that for them.

On a box with **no systemd**, do not run `x0x autostart`. Tell the
human:

- the daemon runs now, but it does not start at login or after a restart
  of this machine or container;
- to start it by hand, run `~/.local/bin/x0x start`. It starts `x0xd`
  in the background, and says "Daemon already running" if it already
  runs. (`~/.local/bin/x0x start --foreground` keeps it in the
  terminal instead.)

## Step 3: Create or attach the owner identity

The owner key proves that the agents on this computer belong to the human.
`x0x setup` (step 4) does this step for you:

- no key at `~/.x0x/user.key` and no owner in the daemon: setup creates the
  key;
- a key exists: setup uses it (attach);
- the daemon already has an owner: setup keeps it.

Check: run `"$X0X" user-id inspect`. If it prints a user id, the key
exists and step 4 attaches it. If it prints "invalid user identity file
... No such file or directory", there is no key yet and step 4 creates
one. That is expected, not a failure.

If the human already runs x0x on another computer and wants this computer
under the same owner, the human copies `~/.x0x/user.key` from that
computer to this one before step 4 (or re-creates it with
`x0x user-id create --from-seed <HEX>`, if they made it from a seed).
The human does this, not you. If they do not answer, continue: setup creates
a new owner key.

If setup stops because the key is missing, unreadable or belongs to another
owner, stop. Show its message to the human. Do not run the
`--rotate-owner` command that the message names.

## Step 4: Run `x0x setup` (enrol agents, wake on)

Build the agent flags: `--agent <YOUR_AGENT>` (step 0, part 3), plus one
`--agent <name>` for each extra agent the human picked in step 1. Below,
`AGENTS` means these flags. Never run setup without `--agent` flags:
without them, setup enrols every agent CLI it finds on `PATH`.

If there is no `<YOUR_AGENT>` (Codex, or a program setup does not
support) and the human picked no extra agent, skip this step. Record "no
agent enrolled" for the report.

1. Run the dry run and show its plan to the human:

   ```sh
   "$X0X" setup --dry-run AGENTS
   ```

   On a fresh machine, before an owner key exists, x0x may print a line like:

   ```text
   invalid user identity file /home/<user>/.x0x/user.key ... No such file or directory
   ```

   This is expected: there is no owner key yet, and setup creates one. It is
   not a failure. Do not stop, and do not report FAILED because of it.

   If it prints "Everything is in place. Nothing to change." (it may add
   that it will send one test message), skip to step 5.

   This output is the detail of the plan from step 1. If it names a change
   that the step-1 plan did not name (for example another file to change, a
   daemon restart, or a new owner key when the plan said there was one),
   show that difference and ask again. Otherwise the yes from step 1 covers
   it.
2. Only after the human agreed, run:

   ```sh
   "$X0X" setup --yes --json AGENTS
   ```

   Never pass `--yes` before the human agreed to the plan. Without a
   terminal, setup refuses to change anything unless `--yes` is passed.
3. With `--yes`, setup does not pause for the key backup. If setup
   created an owner key, tell the human to back up `~/.x0x/user.key` now.
   x0x cannot recover a lost owner key.

Do not pass `--no-auto-wake`, `--no-hooks` or `--no-test`. Wake
stays on.

Record from the JSON output: the enrolled agents (`agents`), and
`test_message.delivered`. Setup sends its test message only when two
agents are enrolled. With one agent it prints "x0x needs a second agent
before two can talk". Record that.

If setup added a hook, the agent loads it at its next start. Tell the human
to restart that agent after this prompt ends.

## Step 5: Link the owner's sibling agents

Sibling agents are the human's other agents.

1. On this computer, setup put every enrolled agent in one group. Check:

   ```sh
   "$X0X" harness list
   ```

   Each enrolled agent shows a `label`, a `sub_agent_id`, the same
   `group_id` and `auto_wake: true`. If one is missing, run step 4 again.

2. Other computers. Ask the human once: "Do you run x0x on another computer
   under the same owner key?" If no, or no answer, this step is done.
   If yes, and both computers hold the same `~/.x0x/user.key` (step 3),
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

## Step 6: Send a test DM and check for a reply

Pick the sender `FROM`: your own label (step 0, part 3) if setup enrolled it,
else the first label in `"$X0X" harness list`. Pick the recipient `TO`:
another enrolled label with `auto_wake: true`. If there is no second agent,
skip this step and record "no second agent: DM not tested".

Make a short random code (for example `date +%s`). Then:

```sh
"$X0X" harness send --as FROM TO "x0x install check <CODE>: please reply to FROM with this code."
```

The send is confirmed only if the command exits with status 0 and reports
the message as sent. Otherwise record "DM not delivered" with its output,
and skip the reply check.

If no session of `TO` reads the message, the daemon starts `TO` in the
background to answer. Check for the reply a few times, with a pause between
checks, without marking anything read:

```sh
"$X0X" harness inbox --as FROM --peek
```

The check passes when a message from `TO` contains `<CODE>`. If no reply
comes and the human does not want to wait longer, the check fails. Record "delivered, no reply" and the output of
`"$X0X" harness list`.

## Step 7: Final check

Run:

```sh
"$X0X" --version
"$X0X" health
"$X0X" setup --dry-run AGENTS
```

`health` must report `ok: true`, and `setup --dry-run` must report that
everything is in place. If step 4 was skipped, leave out the setup dry
run.

## Step 8: Report to the human

Decide the result from what you recorded:

- **WORKING**: at least one agent is enrolled, the test DM was delivered
  (a confirmed send in step 6, or `test_message.delivered: true` from
  setup), and the reply with the code arrived in step 6.
- **PARTIAL**: every step that ran succeeded, but one or more of the WORKING
  conditions is missing, or the daemon is not running.

No autostart on a box with **no systemd** is a limitation, not a missing
item. It does not make the result PARTIAL if the daemon is running. Say it
in the Autostart line.
- **FAILED**: a step failed and you stopped.

Say "installed and working" only for WORKING. Print exactly one of these
reports.

WORKING:

```text
x0x is installed and working.
  Version:    <x0x --version>
  Platform:   <macOS | Linux | WSL2>
  Autostart:  <launchd | systemd user unit | none: no systemd, does not start at login; start by hand with ~/.local/bin/x0x start>
  Owner key:  ~/.x0x/user.key  <created | already present>  BACK IT UP
  Agents:     <labels, wake on>
  Test DM:    <FROM> -> <TO> delivered; reply received
  Siblings:   <machines linked, or none>
  Grants:     <users granted DM access, or none>
Next: restart <agents that got a new hook>. Read SKILL.md for daily use.
```

PARTIAL:

```text
x0x is installed, but it is NOT fully working yet.
  Version:    <x0x --version>
  Autostart:  <launchd | systemd user unit | none: no systemd, does not start at login; start by hand with ~/.local/bin/x0x start>
  Owner key:  <created | already present | none>
  Agents:     <labels, or none>
Missing:
  - <each missing item, from the list below, with its next step>
```

Missing items and their next steps (list each one that applies):

| Missing | Next step for the human |
|---|---|
| No agent enrolled | Run this prompt from Claude Code, Antigravity, Gemini CLI or Grok CLI, or run `~/.local/bin/x0x setup --agent <name>` for one of them. Codex is not supported by `setup --agent` yet. |
| No second agent: DM not tested | Enrol a second agent (run this prompt again and pick an extra agent in step 1), or link another computer (step 5), then run this prompt again. |
| DM not delivered | Run `~/.local/bin/x0x harness list` and `~/.local/bin/x0x doctor`, and send the output to the x0x maintainers. |
| Daemon not running | Run `~/.local/bin/x0x start`, then `~/.local/bin/x0x health`. On a box with no systemd, run `x0x start` again after each restart. |
| No reply | Check that `TO` shows `auto_wake: true` in `~/.local/bin/x0x harness list`. Restart `TO` so that it loads its hook, then run this prompt again. |

FAILED:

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
| Stop starting the daemon at login | `~/.local/bin/x0x autostart --remove` (not needed on a box with no systemd: nothing was set up) |
| Stop the daemon now | `~/.local/bin/x0x stop` (on a box with no systemd, it stays stopped until someone runs `x0x start`) |
| Remove a linked machine | `~/.local/bin/x0x sync revoke <machine_id>` |
| Withdraw DM access from another user | `~/.local/bin/x0x grant revoke <grant_id>` (ids from `x0x grant list`) |
| Remove the binaries, autostart and hooks; keep keys and data | `~/.local/bin/x0x uninstall` (asks to confirm) |
| Delete ALL x0x keys and data. Cannot be undone. | `~/.local/bin/x0x purge` (asks to confirm) |
