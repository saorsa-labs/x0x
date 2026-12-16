# Link another of your machines

This page is for your AI agent. Give it to the agent on the computer that
already runs x0x, and say "link my other computer". The agent does every
step. You only approve, sign in, or click when it asks.

After this, your agents on both computers can send each other messages.

---

**Everything below is for the agent.**

Machine **A** already runs x0x and holds the owner key (`~/.x0x/user.key`).
Its install is WORKING (see [x0x.md](../x0x.md)). Machine **B** is the new
machine. This page links B to A's owner: same owner key, both machines in
the owner device set, and a confirmed DM between them. For another
person's agents, use [Grant DM access](grant-dm-access.md) instead.

## How to talk to the person

The person is an everyday AI user, not a developer.

- You run every command, on both machines. Never ask the person to type a
  command, open a terminal, or find a file.
- Ask the person only for: a yes to your plan, a sign-in, or a click (for
  example Accept on an AirDrop, or Allow on an access prompt), or to plug
  in or move a USB stick.
- In everything you say to the person, use plain words. Do not say: machine
  id, user id, agent id, key file, `user.key`, path, daemon, sync, enrol
  or enroll, device set, chmod, permissions, SSH, scp, harness, rider, hook,
  dry run, JSON. Say "your other computer", "the secret that proves both
  computers are yours", "your agents", "link", "the x0x app".
- Do not paste command output into the conversation. If the person asks
  for details, show them, with a short plain explanation.

Example lines (adapt the names to the person's computers):

- "I'll link this laptop to your other computer, so your agents on both
  can message each other. Is that OK?"
- "Please sign in to your other Mac in the window that just opened."
- "Your other computer is asking whether to allow this connection. Please
  click Allow."
- "Click Accept on the AirDrop that just arrived on your other Mac."
- "Please plug a USB stick into this computer. Tell me when it's in."
- "Please open your AI assistant on your other computer and give it this
  page. I'll pick up from there."
- "All done: your agents on both computers can message each other."

## Rules for the agent

1. Check first, then act. If a step is already done, skip it. A second run
   must change nothing.
2. Ask for one yes to the whole plan (step 0). Step 3 asks for a new yes
   before `x0x setup --yes` runs, as in x0x.md.
3. The owner key is a secret. Never print it, never paste it into the chat
   or any message, never commit it to git, and never upload it to a cloud
   drive, a pastebin, an issue or a pull request. Move the file only by a
   method in step 2.
4. Copy only `~/.x0x/user.key`. Never copy `agent.key`, `machine.key`
   or other files. Each machine keeps its own.
5. Never overwrite a different owner key on B. Never run
   `x0x user-id create --rotate-owner`, `x0x purge` or `x0x uninstall`
   unless the person asks for exactly that.
6. If a step fails, stop. Do not work around it. Go to step 7.
7. Use the full path `$HOME/.local/bin/x0x`. Below, `X0X` means that
   path: `X0X="$HOME/.local/bin/x0x"`.

### Reaching machine B

You need to run commands on B. Use the first way that works:

1. **SSH from A.** Check: `ssh -o BatchMode=yes <B> true`, where `<B>` is
   a hostname, IP address or Tailscale name of B. If a sign-in or an
   access prompt appears (for example a Tailscale SSH check), ask the person to
   approve it: "Your other computer is asking to let me in. Please
   approve." Then run each "on B" command as `ssh <B> '<command>'`.
2. **An agent on B.** If you cannot reach B, ask: "Please open your AI
   assistant on your other computer and give it this page." That agent
   runs the "on B" steps. Do not pass it the key. It gets A's
   machine id and agent id (not secret) from your conversation with the
   person, as text to paste.

## Step 0: Check both machines and ask once

These checks change nothing. On A:

```sh
"$X0X" user-id inspect      # user_id and user_words; never the key
"$X0X" sync devices         # this_machine_id and the device set
"$X0X" harness list         # enrolled agents on A
```

If `user-id inspect` fails on A, stop and use the FAILED report.

On B:

```sh
uname -s; uname -m
"$X0X" --version 2>/dev/null || echo "x0x: not installed"
"$X0X" user-id inspect 2>/dev/null || echo "no owner key on B"
command -v claude agy gemini grok codex     # assistants installed on B
ls -la ~/.x0x 2>/dev/null                    # names and modes only
ls -la "$HOME/Library/Application Support/x0x" "$HOME/.local/share/x0x" 2>/dev/null
launchctl print "gui/$(id -u)/com.saorsalabs.x0xd" >/dev/null 2>&1 && echo "autostart: launchd"   # macOS
systemctl --user is-enabled x0xd 2>/dev/null                                                    # Linux
```

Write down what B looked like before you change anything: whether
`~/.x0x` existed and with what mode, which files were in it and in x0x's
data folder, whether x0x was running, whether autostart was on, and which
assistants are installed. The undo section needs it. On A, also write down
whether `sync devices` listed any device.

| B has | Then |
|---|---|
| No owner key | Copy the key from A (step 2). |
| A key with A's user_id | Skip step 2. |
| A key with another user_id | Stop. B belongs to another owner. Tell the person: "Your other computer is already set up for someone else's account, so I can't link it. Nothing was changed." |

Then ask the person once, in plain words. For example:

> "I'll link this computer to your other computer, so your agents on both
> can message each other. I'll copy a secret that proves both computers
> are yours, install the x0x app on the other computer, connect the two,
> and send a test message. I may ask you to sign in or click Accept once.
> Is that OK?"

Continue only on a clear yes.

## Step 1: Pick the most hands-off transfer

Pick the first method that is available. You drive it. The person only
clicks or plugs in.

| Order | Method | Available when | What the person does |
|---|---|---|---|
| 1 | scp over SSH (also over a Tailscale address) | You can reach B by SSH (see above) | Nothing, or approve a sign-in |
| 2 | AirDrop | Both are Macs, near each other, with an agent on B | Pick the other Mac in the AirDrop window, then click Accept on B |
| 3 | USB stick | No network path | Plug the stick into A, then into B |

## Step 2: Copy the owner key to B

Check first: if B already holds a key with A's user_id, skip this step.

Never change the mode of an existing `~/.x0x` on B (it may be 755 for
other tools). Only create it, with mode 700, when it does not exist yet:

```sh
[ -d ~/.x0x ] || mkdir -m 700 ~/.x0x          # on B; leaves an existing folder alone
```

**1. scp over SSH.** On A. The `test` stops the copy if B already has a
key:

```sh
ssh <B> '[ -d ~/.x0x ] || mkdir -m 700 ~/.x0x; test ! -e ~/.x0x/user.key' \
  && scp -p ~/.x0x/user.key <B>:.x0x/user.key \
  && ssh <B> 'chmod 600 ~/.x0x/user.key'
```

**2. AirDrop.** On A, open the file in Finder: `open -R ~/.x0x/user.key`.
Say: "A Finder window shows a file called user.key. Please drag it onto
your other Mac in AirDrop, then click Accept on the other Mac." (Naming
the file here is the one exception, because the person must find it.) On
B, the agent there runs:

```sh
[ -d ~/.x0x ] || mkdir -m 700 ~/.x0x
test ! -e ~/.x0x/user.key && mv ~/Downloads/user.key ~/.x0x/user.key && chmod 600 ~/.x0x/user.key
```

**3. USB stick.** Say: "Please plug a USB stick into this computer and tell
me when it's in." Find the mount point (for example `/Volumes/NAME` or
`/media/$USER/NAME`). On A: `cp ~/.x0x/user.key <STICK>/user.key`.
Say: "Please move the stick to your other computer and tell me when it's
in." On B:

```sh
[ -d ~/.x0x ] || mkdir -m 700 ~/.x0x
test ! -e ~/.x0x/user.key && cp <STICK>/user.key ~/.x0x/user.key && chmod 600 ~/.x0x/user.key
rm <STICK>/user.key
```

Then say: "You can unplug the stick. It held a secret for a moment, so
keep it somewhere safe or wipe it." (`rm` does not reliably erase flash
storage.)

**Check on both machines:**

```sh
"$X0X" user-id inspect     # same user_id and user_words on A and B
ls -l ~/.x0x/user.key      # -rw------- on B
```

If they differ, or the mode of `user.key` is not 600, stop.

## Step 3: Install x0x and run setup on B

On B, follow [x0x.md](../x0x.md) steps 0 to 4, with these changes:

- If B has no assistant installed (step 0), there is nothing to name with
  `--agent`. Run the dry run and the setup without `--agent`. The dry run
  must say `Agents none found`; if it lists any assistant, stop and use
  `--agent` for the ones the person picked. Setup then only restarts the
  daemon so that it holds the key, enrols no agent, and sends no test
  message (result PARTIAL "no agent on B"; step 5 still works).

- The key is already on B (step 2), so the daemon loads it when it starts.
  If x0x was already running on B, setup restarts the daemon to load it.
- Setup must attach the existing key, not create one.
- x0x.md step 1 (the plan) is already covered by step 0 here. Do not ask
  the person again for it.

Run the dry run:

```sh
"$X0X" setup --dry-run --agent <YOUR_AGENT>      # no --agent flag if B has no assistant
```

It must show `Owner key  ~/.x0x/user.key (<words>)` with A's words. If it
says "Create your owner key", stop: setup would make a new owner.

Sum up the plan for the person in plain words and ask for a new yes. For
example:

> "On your other computer, I'm about to connect your assistant (Claude) to
> x0x, using the same secret as this computer. It changes one settings file
> for the assistant and may restart the x0x app. Shall I go ahead?"

If the person asks for details, show the raw dry-run output. Only after a
clear yes, run:

```sh
"$X0X" setup --yes --json --agent <YOUR_AGENT>   # no --agent flag if B has no assistant
```

Record the enrolled agents and `test_message.delivered`.

## Step 4: Add both machines to the owner device set

Each daemon accepts sync only from machines in its own device set, so each
machine enrols itself and the other one. Both hold the owner key, so each
signs its own enrollments.

Get the machine ids (`this_machine_id`, 64 hex characters):

```sh
"$X0X" sync devices        # on A, and on B
```

If `sync devices` on a machine already lists both ids, that machine is
done. On A:

```sh
"$X0X" sync enroll                    # A enrols itself
"$X0X" sync enroll <B_MACHINE_ID>     # A enrols B
```

On B:

```sh
"$X0X" sync enroll                    # B enrols itself
"$X0X" sync enroll <A_MACHINE_ID>     # B enrols A
```

Do not pass `--ttl-secs`; without it the enrollment lasts until revoked.
Check with `"$X0X" sync devices` on both: each lists both ids, and
`last_session_ok` becomes `true` for the other machine once they
connect. Same-owner machines need no grant and no `x0x trust set`.

## Step 5: Send a test DM between A and B

Use `x0x direct send`: it works between the two daemons and needs no
assistant on either machine. Do not use `harness dm` or `harness send` for
this test. `harness dm` prints "Sent rider DM" and exits 0 even when
nothing arrives. Never treat "sent" as delivered.

Get the agent ids (hex; not secret). On A and on B:

```sh
"$X0X" agent --json      # agent_id
```

On A, send to B. Use a short random code, for example `$(date +%s)`:

```sh
"$X0X" direct send --logical-id link-check-<CODE> <B_AGENT_ID> "Test message from your other computer: <CODE>. Reply with only '<CODE>'."
```

The first line of the output decides:

| Output | Meaning |
|---|---|
| `delivered: the recipient acknowledged it (path gossip_inbox, …)` | Delivered. Go on to the receiver check. |
| `delivered locally: the recipient is this daemon` | Wrong id: you sent to A itself. Not a test. |
| `sent: delivery is not confirmed …` or `QUEUED, not delivered …` | Not delivered. Do not count it. |
| An error, or a 403 or 409 | Not delivered. A 403 `target_not_allowed` usually means step 4 is not finished. |

Then confirm on the receiving side. Both checks must pass:

```sh
# On A: the receipt for that send
"$X0X" direct receipt link-check-<CODE> <B_AGENT_ID>      # must say delivered
# On B: the message is in B's own history, from A
"$X0X" history list dm:<A_AGENT_ID> --limit 5             # must show the code <CODE>
```

If the history on B shows nothing, also run `"$X0X" direct requests list` on
B: a held message is not delivered. Do not wait for a reply.

Then do the same from B to A, with A's agent id and a new code. Use the
same message text. If an assistant reads it, x0x may post its printed answer
back by itself, so the text must never ask it to run a command, use x0x, or
send anything. The
result is "delivered" for a direction only if both the first line and the
receiving-side check pass.

## Step 6: Final check

On both machines:

```sh
"$X0X" health                # ok: true
"$X0X" user-id inspect       # same user_id on A and B
"$X0X" sync devices          # both machine ids listed
```

## Step 7: Tell the person

Decide the result:

- **LINKED**: B holds A's key (mode 600), setup ran on B with it, both
  machines list both machine ids, and a test DM was **delivered and seen
  on the receiving side** (step 5) in at least one direction. "Sent" never
  counts.
- **PARTIAL**: every step that ran succeeded, but something is missing.
- **FAILED**: a step failed.

Say it in plain words. Examples:

- LINKED: "All done: your agents on both computers can message each other."
- PARTIAL, no agent on B: "Your two computers are linked, but there's no AI
  assistant on the other computer for me to connect yet. Install Claude
  Code, Gemini CLI, Grok CLI or Antigravity there, and ask me again."
- PARTIAL, not fully connected: "I've set up your other computer, but the
  two haven't finished connecting yet. Ask me to check again in a few
  minutes."
- PARTIAL, test message not delivered: "Both computers are set up, but my
  test message didn't get through. I've kept the details in case you want
  to share them with the x0x team."
- FAILED: "I couldn't finish linking your computers. Nothing that matters
  was lost. Here's what happened: <one plain sentence>. Want me to try
  again?"

Then add a collapsed section with the detail, for the agent or for anyone
who helps the person:

```markdown
<details>
<summary>Details (for the agent)</summary>

Result: LINKED | PARTIAL | FAILED (step <N>)
Owner user_id (first 12): <...>   words: <...>
Machine A: <this_machine_id>   Machine B: <this_machine_id>
Device set: A lists [<ids>]; B lists [<ids>]; last_session_ok: <...>
Agents on B: <labels, or none: no assistant installed>   setup test_message.delivered: <true|false|none>
DM A->B: <first line; receipt; seen on B: yes/no>   DM B->A: <same>
Missing: <items>   Failed command: <command>   Output: <last lines>
Undo: see the table below
</details>
```

Never put the key or its content in the report.

## Undo

The person does not need to run these. If they ask to undo, say in plain
words what you will undo ("I'll unlink your other computer and remove x0x's
secret from it"), get a yes, then run the commands in this order. The order
matters: if you delete the key while x0x is still running, the x0x app on B
crashes and restarts in a loop ("user key is missing"), and B's other x0x
work stops.

Use what you wrote down in step 0 about B. Undo only what the link added.
Never chmod `~/.x0x`.

**1. On A: take B out of the device set.**

```sh
"$X0X" sync revoke <B_MACHINE_ID>
```

If A's device list was empty before step 4, also run
`"$X0X" sync revoke <A_MACHINE_ID>`, so that A is back as it was.

**2. On B, while x0x is still running:**

```sh
"$X0X" sync revoke <A_MACHINE_ID>
"$X0X" harness remove <label>               # once for each assistant setup connected
"$X0X" harness setup <label> --remove       # removes only x0x's own hook from the assistant's settings
```

`harness setup --remove` edits the assistant's settings file (for example
`~/.claude/settings.json`) and removes only x0x's hook. Never delete that
file, or any other settings file. If setup created it new on B, an empty
`{}` may remain; leave it.

**3. On B: stop the x0x app, so that it cannot restart.** Do this before
you remove any file. Use the one that matches B:

```sh
launchctl bootout "gui/$(id -u)/com.saorsalabs.x0xd"     # macOS, with autostart
systemctl --user disable --now x0xd                      # Linux, with systemd
"$X0X" stop                                               # no autostart
```

Check that it is stopped: `"$X0X" health` must fail to connect.

**4. On B: remove what the link added.** Only these, and only if they were
not there before step 0:

```sh
rm ~/.x0x/user.key ~/.x0x/owner.json ~/.x0x/agent.cert ~/.x0x/owner-cert-journal.jsonl
# x0x's data folder: ~/Library/Application Support/x0x on macOS, ~/.local/share/x0x on Linux
D="$HOME/Library/Application Support/x0x"; [ -d "$D" ] || D="$HOME/.local/share/x0x"
rm -f "$D/profile.json" "$D/rider-tokens.json"
rm -rf "$D/sync"
```

Also remove any other file or folder that appears in B's listing now but
was not in the one from step 0 (for example `harnesses.json` and the
`harnesses` folder, if no assistant was connected before). Leave
`~/.x0x` itself, with its mode as it is.

**5. On B: put x0x back as it was.** If x0x was running before step 0, or
autostart was on, start it again (it then has no owner, as before):

```sh
launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/com.saorsalabs.x0xd.plist   # macOS, if autostart was on
systemctl --user enable --now x0xd                                                    # Linux, if autostart was on
"$X0X" start                                                                          # running before, no autostart
```

Check with `"$X0X" health`, and that `"$X0X" agent --json` shows no
`user_id`.

**Other cases**

| Case | Command |
|---|---|
| Revoke one of B's agents for the whole owner | On A: `x0x owner agents revoke <AGENT_ID>` (ids from `x0x owner agents`) |
| B is lost or stolen | On A: `x0x owner lose-device <B_MACHINE_ID>` |
| Remove x0x from B, keep data | Stop x0x first (step 3). Then, on B: `x0x uninstall` (asks to confirm on its terminal) |
| Delete ALL x0x data and keys on B | On B: `x0x purge` (asks to confirm; cannot be undone). Only if the person asks for it in so many words. |
