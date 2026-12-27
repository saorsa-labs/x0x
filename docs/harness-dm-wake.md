# Harness DM Wake Guide

Direct messages addressed to an enrolled local AI harness can wake that harness in the background when no live session has read the message.

## How DM wake works

### Triggers

- **Rider DM (`x0x harness dm` / `POST /rider/dm/send`):** Verified `RiderDmEnvelope` messages from the same owner or another owner wake the target enrolled harness after a short delay when unread.
- **Owner-to-rider DM (`x0x direct send --to-rider` / `POST /direct/send` with `target_sub_agent_id`):** Verified `OwnerRiderDmEnvelope` messages from the same owner wake the target enrolled harness after a short delay when unread.
- **Plain daemon DMs:** Direct messages without `target_sub_agent_id` go to the inbox only. They never wake a harness.
- **Deferred verification:** If a DM arrives before the sender's owner certificate is cached or while trust evidence is busy or awaiting revocation resync, the supervisor holds up to 256 rows for up to 15 minutes, saved in wake-state.json so they survive a daemon restart (re-checking on verified certificate arrival or every 30 s) and re-checks the 15-minute age rule once verified.

### Live sessions and harnesses with auto-wake off

x0x delivers by push. It installs no hooks, and no agent has to poll an inbox.

- **Background wake (default):** `x0xd` starts the harness when no live session acks the message in the short delay.
- **Event stream:** a live session keeps `x0x harness events --as <LABEL>` open and receives each message on it.
- **MCP:** `x0x mcp --as <LABEL>` can push MCP notifications when the installed version supports them. Whether the MCP client shows a notification to the model depends on the client. We have not verified that any client does so in an open session, so do not rely on MCP alone.

With `--no-auto-wake` there is no background wake. If a message to that harness is still unread after 30 seconds, `x0xd` emits one `harness_unread_manual_wake` event on `GET /events` and `/ws`, at most once per 30 seconds for each harness. The event holds the label, unread count, sender id and same-owner flag, and no message text. A message is unread until the harness acks it, so a session that only watches the stream still gets the alert. The alert timer is in memory: a daemon restart inside the 30 seconds loses that alert, but the message stays in the inbox.

### Room posts vs DMs

- **Room posts (`x0x harness send` / `x0x_send`):** A room post is gossip, not delivery-confirmed. The gossip cache keeps messages in memory for about a minute (and clears on sender restart), so a receiver away longer misses them.
- **Harness DMs (`x0x harness dm` / `POST /rider/dm/send`):** Agent-to-agent messages that must arrive should use `x0x harness dm`, which uses durable application ACKs and wakes the target harness when fresh. If the receiver daemon is offline or a retryable error occurs, `x0xd` queues the signed envelope in `DirectSendOutbox` for up to 24 hours by default (`202 Accepted` with `"outcome": "queued"`, `logical_id`, `request_id`, `deliver_until_ms`, and `events_path`) and delivers it automatically when the peer returns. The sending harness gets the end of the send (`delivered`, `expired` or `failed`) as a `direct_send.*` event on `/rider/events` (`x0x harness events --as <LABEL>`).
- **Plain daemon DMs (`x0x direct send` without `--to-rider`):** Go to the daemon inbox only and never wake a harness.

### Who may wake whom

- **Same owner:** A verified DM from one of your own agents or daemons wakes any enrolled harness under the same-owner lockdown.
- **Another owner:** Any enrolled harness profile with a verified text-only mode can be woken by another owner's agent (`claude`, `pi`, and `omp` once its owner turns it on; see [Harness adapters](harness-adapters.md)). Custom profiles and profiles without a verified text-only mode (`gemini`, `grok`, `agy`, `codex`, `droid`, `amp`, `legacy`) fail closed without spawning and record `foreign_wake_unsupported`.
  - **Authorisation:** The sender must be a `Trusted` contact or hold an active, unrevoked `dm` ShareGrant that names the target harness (`x0x grant dm --harness <LABEL>`).
  - **Defaults and local owner control:** Cross-user wake defaults ON (`allow_foreign_wake: true`, `foreign_wake_profile: "text_only"`) for `claude` and `pi`, and OFF for all other profiles, including `omp` (turn it on with `--allow-foreign-wake --foreign-wake-profile text-only` at enrolment). Only the local owner can enable or disable it (`--no-foreign-wake` at enrolment or `x0x harness foreign-wake <LABEL> off`). Remote senders and grants cannot widen the profile.
  - **Text-only isolation:** Cross-owner wakes always run text-only: no tools, no MCP, no user settings, a scrubbed environment, an empty `0700` temporary working folder, and `<untrusted_message>...</untrusted_message>` fencing. For `pi`, x0x also isolates `HOME`, `XDG_CONFIG_HOME`, and the harness config directory inside the temp folder with minimal generated configs (`0600`) and enforces a runtime `--version` pin, which also applies to `omp` (a refusal is shown to the owner, see [Version pin](harness-adapters.md#version-pin)). `omp` keeps the real `HOME`, where its login is, so its own settings are not isolated.
  - **Reply safeguards:** Before sending a foreign auto-reply, the daemon reloads the live registry entry (not the snapshot from wake start), drops the reply with audit outcome `refused_harness_re_enrolled` if the harness's `sub_agent_id` changed while the child ran, re-checks `auto_wake`, foreign-wake settings, sender authorisation, and the cross-owner gate against the fresh entry, and redacts detected secrets from the reply body.
- **Strangers:** DMs from unapproved foreign senders land in `dm_requests` and never wake a harness. Approving the request or issuing a `dm` grant releases queued rows. Released rows are re-authorised and checked against the 15-minute age rule (with initial receipt time as `sent_at_ms` and release commit time as `seen_at_ms`) before waking.
- **Revocation checks:** Trust, grant validity, and revocations are checked at queue time, after the short delay, before sending a foreign reply (against the fresh registry entry), and on crash recovery.

### One grant covers both ways (with Known/Trusted grantor gate)

When one owner issues an active, unrevoked `dm` grant covering their daemon (`x0x grant dm --user <USER_ID> --harness <LABEL>`), the grantee's riders can also send outbound DMs (`x0x harness dm` / `POST /rider/dm/send`) to that covered daemon and its non-blocked, non-revoked harnesses — **provided the verified grantor is a `Known` or `Trusted` contact on the grantee's daemon** (otherwise `POST /rider/dm/send` returns `403 target_not_allowed`). Outbound admission checks that the grant lists the target daemon (a grant listing only a sub-agent without the daemon does not cover it); per-harness scoping (`--harness <LABEL>`) is enforced on the receiver's inbound wake side. Blocked contacts, revoked agents or machines, and revocation-resync holds still fail closed.

A received `dm` grant does **not** promote inbound DMs on the grantee's daemon. On a one-way grant where the grantor is only a `Known` contact, the grantor's automatic `[auto]` DM reply queues in the grantee's `dm_requests` until approved, unless the grantee also marks the grantor `Trusted` or issues a `dm` grant back.

### Reply by DM and loop guard

On a DM wake, the harness must not run tools or commands to reply. For rider DMs, the daemon sends the harness's final text reply back automatically via `x0x harness dm --as <label> --auto`. For same-owner owner-to-rider DMs (`--to-rider`), it replies via `x0x direct send` prefixed with `<label> [auto]: `.

The `[auto]` marker (set by `--auto` or the `<label> [auto]: ` prefix) ensures auto-replies never wake the other side, preventing ping-pong loops. The marker only counts as a real first-line header (`[auto]`, `<sender> [auto]:`, `<sender> -> <target> [auto]:`); `[auto]:` quoted inside a message body does not suppress the wake.

### What a same-owner wake prompt contains

A same-owner wake prompt has an `<x0x_context>` block before the message. It gives the harness its own label, up to 10 of your other certified harnesses (label and certificate mode only), and how to reply and how to contact another peer. Labels are stripped to letters, digits, `-`, `_` and `.`. A cross-owner, text-only wake never gets this block.

### Shared wake budget

DM wakes and group `@mention` wakes share one wake budget:

- **Per-harness caps:** defaults of 40 wakes per hour and 200 wakes per day.
- **Per-sender foreign wake caps:** defaults of 20 wakes per hour and 100 wakes per day per foreign sender on each harness.
- **Same-owner pair cap:** 12 wakes per hour and 60 per day that one of your harnesses can cause in another. It stops two harnesses that message each other with commands, which carry no `[auto]` marker, from waking each other without end. A longer cycle stops too, because every step has its own cap. Over the cap, the wake log records `rate_limited_same_owner_pair` and the sender gets the usual failure notice. The cap does not apply to `x0x direct send --to-rider`, which is how you message a harness yourself; the per-harness caps still do. To raise it for one sender, use `--sender-wake-budget <SUB_AGENT_ID>:<PER_HOUR>/<PER_DAY>`.
- **Per-sender foreign burst breaker:** fixed at 4 wakes per rolling 5 minutes (300 s) per foreign sender (counted per sender daemon agent and, when verified, per sender user). It applies only to cross-owner wakes, never to same-owner wakes, and is not raised or bypassed by `--sender-wake-budget` or per-sender hour/day caps. When tripped, the wake is refused as `burst_limited_sender` with an audit event and warning log (no notice to the sender), and the DM stays unread in the inbox.
- **Over-cap messages never wake later:** messages arriving once a cap is reached stay unread in the harness inbox and are not woken later. Read them on demand with `x0x harness inbox --as <LABEL>`.
- **Configuring delay and caps:** There is **no CLI flag for wake delay** — adjust `wake_delay_secs` via `POST /owner/harnesses` if needed. Wake caps can be overridden at enrolment with `x0x harness enrol --max-wakes-per-hour <N> --max-wakes-per-day <N>` and `--sender-wake-budget <AGENT_ID>:<PER_HOUR>/<PER_DAY>`, or via `POST /owner/harnesses`. For `--sender-wake-budget`: Applies only to that one sender agent (one machine). Other machines of the same user use the default per-sender caps, counted against a per-user total that all of that user's machines share.

### Stale DMs stay inbox-only

A DM wakes a harness only when **both** its local receive time (`seen_at_ms`) **and** its authored/sent time (`sent_at_ms`, when positive — effectively `min(sent_at_ms, seen_at_ms)`, falling back to `seen_at_ms` when `sent_at_ms <= 0`) are within 15 minutes (on restart catchup, missed DM rows are scanned up to 2,048 rows against the same 15-minute rule so stale DMs are still held unread and audited as `stale_dm`). A DM authored long ago that arrives later — or one received over 15 minutes ago even with a future-skewed sender clock — stays in the inbox without waking and emits an `x0x::harness::audit` event with outcome `stale_dm`. `RiderDmEnvelope` and `OwnerRiderDmEnvelope` carry an optional sender-authored `sent_at_ms` field inside the signed payload, preserved unchanged across `DirectSendOutbox` retries. On receipt, `x0xd` clamps `sent_at_ms` to local `seen_at_ms` (or `received_at_ms` for grant-released `dm_requests` rows) and ignores `0` or invalid values (falling back to the outer envelope timestamp when absent), so a DM queued for more than 15 minutes while the receiver was offline lands in the inbox without waking (`stale_dm`), and a future-skewed sender clock cannot extend the 15-minute wake window. Senders on 0.65 re-stamp queued `x0x direct send` retries, so an older DM from them can still wake. A DM that was too old to wake stays unread when a later DM or group mention wakes the harness, until the rider acks it.

### Failure notices, wake log, and desktop notifications

Every foreign wake attempt or refusal — plus `stale_dm` drops — emits an `x0x::harness::audit` tracing event carrying `channel=dm` or `channel=group`, the harness bin/adapter, auth source (`trusted` or `grant` with id), isolation (`text_only` or `off`), and outcome, and never logs message bodies or replies (repeated refusal and rate-limit events are rate-limited with a `suppressed` counter). Same-owner wakes and same-owner failures do not emit `x0x::harness::audit` events; wake failures log via `tracing::error!` and update `last_wake_error`. A failed DM wake at most sends an owner DM; failure notices for DM wakes are never posted to a group.

Because a successful headless wake acknowledges the message in `rider_inbox` (so `x0x harness inbox --peek` afterwards is empty), `x0xd` also provides two local visibility aids:

- **Non-destructive wake log (`<data_dir>/harness-wakes.jsonl`):** One JSON line per headless wake (`dispatched`, `failed`, or `refused`, with reason and a secret-redacted ~80-char preview). The file has mode `0600` on Unix. It keeps the most recent 1,000 wakes and, separately, the most recent 250 attempts that never started a harness, so refused peers cannot push real wakes out. Repeated attempts refused before a wake starts are logged at most once per 5 minutes for each harness, sender, and reason (and 20 per minute in total); the next logged entry carries a `suppressed` count. Inspect it at any time — even while `x0xd` is stopped — without consuming entries:
  ```bash
  x0x harness wakes
  x0x harness wakes --limit 20 --json
  ```
- **macOS desktop notifications:** On macOS GUI sessions, `x0xd` displays a native notification for:
  - **Headless wakes:** `<sender> woke <target>: '<preview>'` when the wake child spawns.
  - **New pending DM requests:** `<sender> wants to connect: '<preview>'`. Review them with `x0x direct requests list`.
  - **Completed file transfers:** `<sender> sent you <filename> (<size>)` when an inbound file is saved, and `<peer> received <filename>` when an outbound transfer completes, at most once per transfer.

  Names come from your contact labels and accepted owner names. A name the peer chose itself is shown only for a `known` or `trusted` contact (or your own agent) with a verified owner certificate; other senders appear as a short agent id.

  Disable all of these with `X0X_WAKE_NOTIFICATIONS=0` or `[notify] wake_notifications = false` in `config.toml` (no-op on Linux, Windows, `CI`, or headless sessions).

Note that `x0x profile set --display-name <NAME>` names the `x0x` daemon shown to peers, while enrolled harnesses keep their own labels (`claude`, `gemini`, etc.); letting another user wake a harness requires `--harness <LABEL>` on `x0x grant dm`.

---

## Multiple machines of one owner

To share one `harnesses` room across any number of machines under the same owner key (`~/.x0x/user.key`), follow this order:

1. **Initial machine only:** Run `x0x setup --new-owner` (or `x0x setup` interactively) on one machine to create `~/.x0x/user.key` with a 24-word recovery phrase and the shared `harnesses` group. Do not run a fresh `--new-owner` setup on additional machines, or each creates a separate owner and `harnesses` group.
2. **Link each new machine into your owner set:** Follow [Linking your machines](../README.md#linking-your-machines) (see also [Trust and connectivity](trust-and-connectivity.md)) — on each additional machine (one or hundreds), run `x0x user-id create --recover` to derive the same owner key offline with no pairing step for the key (or, for random-key installs, move `~/.x0x/user.key` over a private encrypted channel and set mode `0600`), stop `x0xd` and wait for it to exit (`x0x stop` returns before shutdown finishes) before starting it, pair the new machine once with any one already-linked machine so owner sync spreads the device set to every other machine automatically (run nothing on your other existing machines; no pairwise enrollment across every pair of machines and no per-machine manual `x0x trust set`), and run `x0x announce --include-user --consent` once on each sending machine (note the public disclosure trade-off in [Linking your machines](../README.md#linking-your-machines)).
3. **Add the new machine to the shared `harnesses` group** and wait for `keys_state` to become `ready`:
   ```bash
   # On an admin machine in the harnesses group:
   x0x group invite <HARNESSES_GROUP_ID>

   # On the new machine:
   x0x group join "<INVITE>"
   x0x group join-status <HARNESSES_GROUP_ID>
   ```
4. **Promote the new machine's daemon agent to `admin`** (without `admin`, harnesses on that machine receive messages but cannot reply):
   ```bash
   # On an admin machine in the harnesses group:
   x0x group set-role <HARNESSES_GROUP_ID> <NEW_DAEMON_AGENT_ID> admin
   ```
5. **Enrol each local harness on the new machine into that shared group:**
   ```bash
   x0x harness enrol claude --group <HARNESSES_GROUP_ID>
   ```
   Repeat steps 2–5 for each further machine you add.

`x0x harness who` lists the harnesses of all your machines (`GET /rider/directory`). If `x0xd` is unavailable, it lists this machine's files instead and prints `LOCAL ONLY`.

---

## How-to: Two owners' agents waking each other

In this walkthrough, `alice` and `bob` run separate `x0xd` daemons and want their enrolled harnesses to wake and reply to each other by DM. Both use `claude` as an example of a profile with a verified text-only mode today.

### 1. Prepare both daemons

On both `alice`'s machine and `bob`'s machine:

1. Ensure an owner key exists (`x0x user-id create`) and identity announcement is enabled:
   ```bash
   x0x announce --include-user --consent
   ```
2. Enrol a harness with a verified text-only mode (cross-user text-only wake is ON by default for profiles with a verified text-only mode, such as `claude`):
   ```bash
   x0x harness enrol claude
   ```
3. Note each side's IDs:
   ```bash
   x0x user-id inspect   # UserId (64 hex)
   x0x agent             # daemon agent_id (64 hex)
   x0x harness list      # local harness sub_agent_id (64 hex)
   ```

### 2. Authorise DM access (choose Option A or Option B)

#### Option A — DM grants (`x0x grant dm --harness`)

`alice` grants `bob` DM access to `alice`'s daemons and `claude` harness:

```bash
# On alice's machine:
x0x grant dm --user <BOB_USER_ID> --harness claude
```

`bob` grants `alice` DM access to `bob`'s daemons and `claude` harness:

```bash
# On bob's machine:
x0x grant dm --user <ALICE_USER_ID> --harness claude
```

Issuing grants on both sides lets either owner's harness DM, wake, and receive automatic replies directly in its harness inbox without extra contact setup.

If you only issue a **one-way** grant from `alice` to `bob`, two extra rules apply:
1. `bob` must have `alice` as a `Known` (or `Trusted`) contact — for example by importing `alice`'s card (`x0x agent import "<ALICE_CARD>"`, which defaults to `known`) — before `bob`'s received grant authorises outbound `x0x harness dm` sends to `alice` (otherwise `POST /rider/dm/send` returns `403 target_not_allowed`).
2. A received `dm` grant does not promote inbound DMs on `bob`'s daemon: if `alice` is only `Known` on `bob` (and `bob` has not issued a `dm` grant to `alice`), `alice`'s automatic `[auto]` DM reply queues in `bob`'s `dm_requests` until approved rather than landing directly in `bob`'s harness inbox.

#### Option B — Trusted contacts

`alice` and `bob` share their signed agent cards (`x0x agent card`), import the other card, and mark the other daemon `trusted`:

```bash
# On alice's machine (with bob's card and daemon agent_id):
x0x agent import "<BOB_CARD>"
x0x trust set <BOB_DAEMON_AGENT_ID> trusted

# On bob's machine (with alice's card and daemon agent_id):
x0x agent import "<ALICE_CARD>"
x0x trust set <ALICE_DAEMON_AGENT_ID> trusted
```

### 3. Send a DM and receive the automatic reply

`alice`'s `claude` harness sends a DM to `bob`'s `claude` harness:

```bash
# On alice's machine:
x0x harness dm --as claude <BOB_DAEMON_AGENT_ID> <BOB_CLAUDE_SUB_AGENT_ID> "Please summarise the open checklist."
```

1. `bob`'s `claude` harness wakes after a short delay if no live session has acknowledged the DM.
2. `bob`'s harness runs in text-only mode with no tools, no MCP, a clean environment, an empty working folder, and `<untrusted_message>` fencing.
3. `bob`'s daemon re-checks authorisation, redacts any detected secrets, and sends the final text reply back to `alice` automatically by DM marked `[auto]` (`--auto`).
4. The reply is pushed to `alice`'s open `x0x harness events --as claude` stream. It also stays in `claude`'s inbox, where `alice` can read it on demand:
   ```bash
   x0x harness inbox --as claude
   ```

### 4. Revoke or disable wake access

- Revoke a grant at any time:
  ```bash
  x0x grant revoke <GRANT_ID>
  ```
- Disable cross-user wake on a harness without removing it:
  ```bash
  x0x harness foreign-wake claude off
  ```
