# Link another of your machines

Use this page to add a second machine (machine B) to the owner of a machine
that already runs x0x (machine A). Both machines then run under the same
owner key, and their agents can send each other direct messages (DMs).

This is the same-owner counterpart to
[Grant DM access](grant-dm-access.md), which is for another person's agents.

Your AI agent guides every step. You only sign in, approve, or accept a
transfer when the agent asks.

## Who does what

- **Machine A** already runs x0x and holds the owner key
  (~/.x0x/user.key). Its install is WORKING (see [x0x.md](../x0x.md)).
- **Machine B** is the new machine.
- **The agent** is your AI coding agent. It runs on A, on B, or on both.
  If one agent drives both machines, it reaches B over SSH. In each step,
  "on A" or "on B" names the machine where the command runs.
- **You** approve the plan, sign in to SSH or Tailscale if asked, and
  accept an AirDrop or plug in a USB stick if you pick that method.

## Rules for the agent

1. Check first, then act. Each step starts with a check. If the step is
   already done, say "already done" and go to the next step. A second run
   must change nothing.
2. Show the person the plan once (step 0) and get a clear yes. Step 3 asks
   again before `x0x setup --yes`, as in x0x.md.
3. The owner key is a secret. Never print it, never paste it into a chat or
   a message, never commit it to git, and never upload it to a cloud
   drive, a pastebin, an issue or a pull request. Move the file only by a
   method in step 2.
4. Copy only ~/.x0x/user.key. Do not copy ~/.x0x/agent.key,
   ~/.x0x/machine.key or any other file. Each machine keeps its own agent
   and machine keys.
5. Never overwrite a different owner key on B. Never run
   `x0x user-id create --rotate-owner`, `x0x purge` or `x0x uninstall`
   unless the person asks for that exact command.
6. If a step fails, stop. Do not try other commands to work around it. Go
   to step 7 and report.
7. Use the full path `$HOME/.local/bin/x0x` for x0x commands. Below,
   `X0X` means that path: `X0X="$HOME/.local/bin/x0x"`.

## Step 0: Check both machines and show the plan

These checks change nothing.

On A:

```sh
"$X0X" user-id inspect      # prints user_id and user_words; not the key
"$X0X" sync devices         # prints this_machine_id and the device set
"$X0X" harness list         # enrolled agents on A
```

If `user-id inspect` fails on A, stop: A has no owner key to share.

On B:

```sh
uname -s; uname -m
"$X0X" --version 2>/dev/null || echo "x0x: not installed"
ls -l ~/.x0x/user.key 2>/dev/null || echo "no owner key on B"
"$X0X" user-id inspect 2>/dev/null || true
```

Decide the state of B:

| B has | Then |
|---|---|
| No ~/.x0x/user.key | Copy the key from A (step 2). |
| A key with the same user_id as A | The key is already in place. Skip step 2. |
| A key with a different user_id | Stop. B belongs to another owner. Tell the person. Do not overwrite or rotate it. |

Show the person ONE plan: which machine is A and which is B, the transfer
method you propose (step 1), which steps are already done, and that B will
run x0x install and setup with A's owner key. Ask: "Do you want me to
continue?" Continue only on a clear yes.

## Step 1: Pick a transfer method

Pick the first method that works, and say which one you picked:

| Method | Use it when |
|---|---|
| A. scp over SSH (also over a Tailscale address) | A can reach B with `ssh`. |
| B. `tailscale file cp` (Taildrop) | Both machines are on the same tailnet and Taildrop is on. |
| C. AirDrop | Both machines are Macs near each other. |
| D. USB stick | No network path. Prefer an encrypted stick. |

## Step 2: Copy the owner key to B

Check first: if B already holds a key with A's user_id (step 0), skip this
step.

Before any method, make the folder on B:

```sh
# On B (or from A: ssh <B> 'mkdir -p ~/.x0x && chmod 700 ~/.x0x')
mkdir -p ~/.x0x && chmod 700 ~/.x0x
```

**Method A: scp over SSH.** On A, with `<B>` the SSH host (a hostname,
an IP address or a Tailscale name). The `test` stops the copy if B
already has a key:

```sh
ssh <B> 'test ! -e ~/.x0x/user.key' && scp -p ~/.x0x/user.key <B>:.x0x/user.key
ssh <B> 'chmod 600 ~/.x0x/user.key'
```

The person may need to sign in to SSH or approve a Tailscale SSH check.

**Method B: Taildrop.** On A:

```sh
tailscale file cp ~/.x0x/user.key <B>:
```

On B, the person accepts the file if asked. Then move it into place:

```sh
# On B. Linux: tailscale file get puts the file in the given folder.
tailscale file get ~/.x0x/
chmod 600 ~/.x0x/user.key
# On macOS the file arrives in ~/Downloads instead:
#   mv ~/Downloads/user.key ~/.x0x/user.key && chmod 600 ~/.x0x/user.key
```

**Method C: AirDrop.** The person sends ~/.x0x/user.key from A in Finder
and accepts it on B. On B:

```sh
test ! -e ~/.x0x/user.key && mv ~/Downloads/user.key ~/.x0x/user.key
chmod 600 ~/.x0x/user.key
```

**Method D: USB stick.** The person plugs in the stick. On A (replace
`<STICK>` with the mount point, for example /Volumes/NAME or
/media/$USER/NAME):

```sh
cp ~/.x0x/user.key <STICK>/user.key
```

The person moves the stick to B. On B:

```sh
test ! -e ~/.x0x/user.key && cp <STICK>/user.key ~/.x0x/user.key
chmod 600 ~/.x0x/user.key
rm <STICK>/user.key
```

`rm` does not reliably erase data on flash storage. Tell the person to
keep the stick safe, or to wipe it, or to use an encrypted stick.

**Check on both machines.** Run on A and on B:

```sh
"$X0X" user-id inspect
ls -l ~/.x0x/user.key      # must show -rw------- (600)
```

The user_id and user_words must be the same on A and B. If they differ, or
the file mode is not 600, stop. Show only the user_id and user_words to the
person, never the file content.

## Step 3: Install x0x and run setup on B

On B, follow [x0x.md](../x0x.md) steps 0 to 4, with these changes:

- Copy the key (step 2 above) before you run the installer. Then the daemon
  loads the key when it starts. If x0x was already installed and running
  on B, setup restarts the daemon so that it loads the key. That restart is
  in the dry-run plan.
- Step 3 of x0x.md attaches the existing key. Setup must not create a new
  one.

Run the dry run and show its full output to the person:

```sh
"$X0X" setup --dry-run --agent <YOUR_AGENT>
```

The output must show `Owner key  ~/.x0x/user.key (<words>)` with the same
words as A. If the plan says "Create your owner key", stop: the key is not
in place, and setup would make a new owner. If setup stops because the
daemon runs with another owner, stop and show the message.

Ask the person for a new yes. Only after that yes, run:

```sh
"$X0X" setup --yes --json --agent <YOUR_AGENT>
```

Record the enrolled agents and `test_message.delivered`. Setup sends its
own test message only when two agents are enrolled on B.

## Step 4: Enrol both machines in the owner device set

Each daemon accepts sync only from machines in its own device set, so each
machine enrols itself and the other machine. Both machines hold the owner
key, so each one can sign its own enrollments.

Get the machine ids. On A and on B:

```sh
"$X0X" sync devices     # this_machine_id: 64 hex characters
```

Check first: if `sync devices` on a machine already lists both machine
ids, that machine is done.

On A:

```sh
"$X0X" sync enroll                    # A enrols itself
"$X0X" sync enroll <B_MACHINE_ID>     # A enrols B
```

On B:

```sh
"$X0X" sync enroll                    # B enrols itself
"$X0X" sync enroll <A_MACHINE_ID>     # B enrols A
```

Do not pass `--ttl-secs`. Without it, the enrollment lasts until it is
revoked.

Check on both machines:

```sh
"$X0X" sync devices
```

Each machine must list both machine ids. After the machines connect,
`last_session_ok` becomes `true` for the other machine. Enrolled
machines of one owner accept each other's agents automatically. They need
no grant and no `x0x trust set`.

## Step 5: Send a test DM between A and B

Get the target ids on B:

```sh
"$X0X" agent --json        # agent_id: B's daemon agent id
"$X0X" harness list        # label and sub_agent_id of each enrolled agent on B
```

On A, send as an agent enrolled on A (`<A_LABEL>` from
`harness list` on A):

```sh
"$X0X" harness dm --as <A_LABEL> <B_AGENT_ID> <B_SUB_AGENT_ID> "x0x link check from A"
```

The send is confirmed only if the command exits with status 0 and prints
`Sent rider DM to <B_SUB_AGENT_ID> via daemon <B_AGENT_ID>`. Otherwise
record "DM A to B not delivered" with the output. A `403` with
`target_not_allowed` usually means step 4 is not complete yet.

Then do the same from B to A, with A's `agent_id` and an A
`sub_agent_id`. Do not check inboxes and do not wait for a reply.

## Step 6: Final check

On both machines:

```sh
"$X0X" health                # ok: true
"$X0X" user-id inspect       # same user_id on A and B
"$X0X" sync devices          # both machine ids listed
```

## Step 7: Report

- **LINKED**: B holds A's owner key with mode 600, setup ran on B with
  that key, both machines list both machine ids, and the test DM was
  confirmed in at least one direction.
- **PARTIAL**: every step that ran succeeded, but something is missing.
  Name each missing item and its next step:

| Missing | Next step |
|---|---|
| No agent enrolled on B | Run step 3 from a supported agent on B (Claude Code, Antigravity, Gemini CLI or Grok CLI). |
| Device set incomplete | Run the missing `sync enroll` commands from step 4 on the machine that lacks them. |
| DM not delivered | Check `sync devices` on both machines, then run `~/.local/bin/x0x doctor` on both. |

- **FAILED**: a step failed. Name the step, the command and the last lines
  of its output.

Then print the undo commands below. Do not run them.

## Undo

The person chooses what to run.

| Undo | Command |
|---|---|
| Remove B from the owner device set | On A: `~/.local/bin/x0x sync revoke <B_MACHINE_ID>` |
| Remove A from B's device set | On B: `~/.local/bin/x0x sync revoke <A_MACHINE_ID>` |
| Remove an agent enrolled on B | On B: `~/.local/bin/x0x harness remove <label>` |
| Revoke one of B's agents for the whole owner | On A: `~/.local/bin/x0x owner agents revoke <AGENT_ID>` (ids from `x0x owner agents`) |
| B is lost or stolen | On A: `~/.local/bin/x0x owner lose-device <B_MACHINE_ID>` |
| Remove the owner key from B | On B: `~/.local/bin/x0x stop`, then `rm ~/.x0x/user.key`. The daemon on B then has an owner record but no key file; setup on B reports the key as missing until a key is restored. |
| Remove x0x from B, keep data | On B: `~/.local/bin/x0x uninstall` (asks to confirm) |
| Delete ALL x0x data and keys on B | On B: `~/.local/bin/x0x purge` (asks to confirm; cannot be undone) |
