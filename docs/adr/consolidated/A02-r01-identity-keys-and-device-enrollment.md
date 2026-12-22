# A02 Identity Keys and Device Enrollment

- **Status:** Accepted (David, course-correction directive, 7 Nov 2026, ruling 2)
- **Revision:** 1
- **Date:** 2026-10-05
- **Decision owner:** David Irvine
- **Direction:** Confirmed by David (D198) on 2026-10-05 for this team review.
- **Replacement activation:** Active since 7 November 2026. The 15 accepted slots are the live decision authority.
- **Supersedes:** The archived numbered records mapped to this slot in [TRANSFER.md](TRANSFER.md). The archive stays the historical record. Existing implementation gates remain in force.

David accepted the 15 slots at their current revisions on 7 November 2026 (course-correction directive, ruling 2). They are the live decision authority. The numbered records stay in [docs/adr-archive](../../adr-archive/ARCHIVE.md) as the historical record. [docs/adr-archive/move.json](../../adr-archive/move.json) records the archive transfer David accepted on 10 October 2026. Use the [index](README.md) for the current rules.

x0x uses separate identities for a human owner, an agent and a machine. This separation lets the owner grant authority to an agent without giving that agent the owner's key.

## Context

A machine can run several agents. An agent can represent work for a person. A model name, a process ID and an agent identity are not interchangeable. Permission checks must use verified identity evidence.

## Decision

We will retain three identity layers:

- A machine identity authenticates a transport endpoint.
- An agent identity identifies a participant and its signed actions.
- An optional user identity represents the human owner.

The current identities are derived from ML-DSA-65 public keys using SHA-256. Any future change to identity derivation requires a versioned migration under [A15](A15-r01-compatibility-validation-and-decision-rules.md).

Machine and agent keys may be created for a new installation. A user key must never be created without an explicit owner action. An AgentCertificate binds an agent key to its owner. Device enrollment establishes which machines belong to that owner's device set.

Authentication must prove the relevant agent and machine binding. A transport signature alone must not turn an unverified agent name into an authenticated sender.

Device enrollment is a Tier-1 owner-sync record (decided 13 Nov 2026 by Claude under David's delegation of design decisions of 10 Nov 2026; [#1107](https://github.com/saorsa-labs/x0x/issues/1107)). Before this, an `OwnerEnrollment` stayed in the local device store of the device that made it, so another device of the same owner did not learn that a machine is enrolled, and a removal stayed local. These rules apply:

1. The new kind is `DeviceEnrollment` (tag 0x05). The key is the machine ID in lowercase hex. The value is `Enrolled` with the original owner-signed `OwnerEnrollment`, or `Removed` with the removal time `deleted_at_ms`. The new kind and the new value variant come last, so the encoding of the four older kinds does not change. A device keeps kind 0x05 records in their own file (`sync/enrollment_records.json`), so `sync/records.json` holds only the four older kinds and a binary built before kind 0x05 still starts after a rollback. No file that such a binary reads ever holds a kind 0x05 record: not `sync/records.json`, not `sync/journal-intent.json`, and not `sync/apply-pending.json` (which holds only name records). The journal intent holds only the records of the four older kinds, so the all-or-none recovery of an interrupted journal commit covers that part only. The write order of a commit is in the amendment of 14 Nov 2026 below this list. In memory the two files are one register: one version vector, one session record set and one limit. When a key is in both files, the device keeps the record that wins under the merge rule.
2. The owner key signs the record, as for every Tier-1 record.
3. The record version is `2·t + 1` for `Removed` and `2·t` for `Enrolled`, where `t` is `deleted_at_ms` or `enrolled_at_ms`. The standard Tier-1 rule (highest version wins) is not changed. Thus a later time wins, a removal wins at the same millisecond, and a re-enrollment needs a newer time than the removal. A record whose version does not follow this rule, or whose `Enrolled` value names another machine than its key, is refused. A device does not store a received record whose time is more than 300 seconds in the future (the enrollment clock skew bound of owner sync, the same as `EXPIRY_CLOCK_SKEW_SECS`), because its version would outrank every honest record for that machine until then; the other records of the batch still commit.
4. Removals sync as signed records. Without them, a machine removed on one device stays trusted on the other devices.
5. A receiving device applies `Enrolled` through the existing enrollment path, so the tombstone and signature checks stay. It applies `Removed` through an unenroll step that only moves the tombstone forward and removes the device row only when its enrollment is not newer than the removal. A device applies a record only after the session commit is durable. It does not apply an `Enrolled` record whose enrollment is expired, is not signed by the owner, or names another machine; such a record stays in the register. A device ignores records about its own machine. ADR-0018 machine revocation stays separate and still overrides enrollment. Expiry is still checked on every read.
6. SyncV1 moves to protocol 3. A device accepts a `Hello` of version 2 or 3, and the session runs at the lower version. A protocol-2 session never sends or accepts kind 0x05, so a mixed-version fleet keeps syncing the four older kinds. A protocol-2 node refuses a `Hello` of any other version. Thus a device remembers, in memory, the version to send to each peer, and opens the next session with it. A received `Hello` lowers this version only when the peer sent a lower version than this device sent. A session whose commit is durable raises it to at least the higher of the two versions, because the peer accepted the version this device sent, and never lowers it. A session whose commit fails does not raise it. So two sessions that run at the same time cannot leave both devices at protocol 2. After a restart of a protocol-3 device, the first session that it opens to a released protocol-2 device can fail; the next session runs at protocol 2.
7. An enrollment learned this way admits SyncV1 from that machine, because it is owner-signed.
8. At start, and in each reconcile pass of the sync service, a device mints a record for each local enrollment and each local tombstone. An enroll or an unenroll starts a pass. This is safe to repeat, because the version comes from the timestamps. It does not mint a record when the register already holds a record with the same version for that machine, so a restart causes no new records. Also at start, it verifies again and applies every stored kind 0x05 record. A device that ran the first pull request stored received kind 0x05 records without applying them, and a peer does not send a record of an equal version again.
9. `Removed` records are not pruned for now. They count toward the store limit of 4096 records.

Accepted risk: a device that holds the owner key can now enroll a machine for all the owner's devices. That device can already write every other Tier-1 kind. [A10](A10-r01-shared-data-files-and-synchronization.md) already lists enrollment as owner-sync state. The work is in three pull requests: (1) the kind, the value, the version rule and the protocol-3 negotiation; (2) minting, applying, the unenroll step and the start-up migration; (3) documentation and the record source in `/sync/devices`.

Write order of a commit (amendment of 14 Nov 2026 by Claude under David's delegation of design decisions of 10 Nov 2026; [#1107](https://github.com/saorsa-labs/x0x/issues/1107), pull request #1886). This replaces the sentence of rule 1 that said a commit writes its kind 0x05 records to their own file first. That order kept a kind 0x05 record stored and advertised when a later step of the commit failed, and the record was then `Superseded` when it came again, so it was never applied. The order is now:

1. When the batch changes issuance journal values, the commit writes the journal intent first. The intent holds only the records of the four older kinds.
2. The commit then does one register write for both files, in one task that holds every guard of the commit until memory is updated. The write stages both temporary files before a rename. It renames `sync/records.json` first and `sync/enrollment_records.json` second, and then makes both durable.
3. A failure before or at the first rename returns an error, and memory and both files stay as before the batch. A failure of the second rename, or of a later step of the register write, poisons the store, and memory takes what the disk holds. A poisoned store refuses each later commit until the daemon loads the store again.
4. A process stop between the two renames stores no kind 0x05 record of that batch. The journal recovery covers the four older kinds. A later sync session delivers the kind 0x05 records again, and the device accepts them as new.

Thus every stored kind 0x05 record is one whose commit renamed both files. The commit returned that record as accepted, or it returned the poison error when a later step of the register write failed. The file split of rule 1 does not change: no file that an older binary reads holds a kind 0x05 record.

Hosting mode in owner sync (amendment of 24 Nov 2026, [#2182](https://github.com/saorsa-labs/x0x/issues/2182); decided under the A15 amendment of 12 Nov 2026 by the orchestrator session). Before this, an `IssuanceJournal` record carried only the certificate fact (agent, digest, `issued_at`, `not_after`), so a hosting mode (`acp` or `rider`) or label set by `POST /owner/agents/issue` on one owner device did not reach the owner's other devices (see the roster paragraph of 22 Nov 2026 in [A04](A04-r01-agent-attachment-and-inbound-events.md)). The `IssuanceJournal` value does not change, because a device of an older build must still decode and verify it. These rules apply:

1. The new kind is `IssuanceMode` (tag 0x06). The key is the agent ID in lowercase hex, and the value names the same agent. The value holds the mode and label that the agent's last mode-stating journal line states, with that line's certificate digest, `issued_at` and `not_after`. No certificate bytes travel. The new kind and value variant come last, so the encoding of the older kinds and values does not change.
2. SyncV1 moves to protocol 4 under rule 6 above: a device accepts a `Hello` of version 2, 3 or 4, the session runs at the lower version, and only a protocol-4 session sends or accepts kind 0x06. A released protocol-3 device refuses the first protocol-4 `Hello`; the next session runs at 3 and syncs the older kinds as before, and that device keeps the roster behaviour of the 22 Nov 2026 paragraph.
3. A device keeps kind 0x06 records in their own file (`sync/issuance_mode_records.json`). No file that an older binary reads holds one: not `sync/records.json`, not `sync/enrollment_records.json`, and not the journal intent. The write order of rule 2 of the 14 Nov 2026 amendment extends to it: `sync/records.json` is renamed first, then each later-kind file that changed, and memory takes, for each file, what the disk holds.
4. Minting: in each reconcile pass, under the journal hold, a device takes, for each agent, the last mode-stating journal line (file order, the line the roster reads). When that line is a local issuance (not a mode line that owner sync wrote) and states another mode or label than the register's record, the device signs it with the record version set to the line's `issued_at` (Unix seconds). A received record whose version is not its `issued_at` is refused, and one whose `issued_at` is more than 300 seconds in the future is not stored (as in rule 3 of the 13 Nov 2026 paragraph). The device stores the new record only when it wins under the Tier-1 rule. When it does not win, the device yields: it appends the register record's mode line (rule 6), so its roster shows the winner. A statement whose value is larger than the Tier-1 value limit is not stored, because every peer would refuse it and abort the session; `POST /owner/agents/issue` refuses a label longer than 256 bytes. A device whose own statement is dated in the future (its clock ran ahead at issuance) publishes it with that version, and peers do not store it until that time is less than 300 seconds ahead; until then the device and its peers can disagree, and there is no recovery path other than waiting or re-issuing after that time.
5. Conflict rule: the standard Tier-1 rule, unchanged: highest version, then latest signing time, then greatest writer machine, then greatest record hash. Because the version is the issuance second, the statement of the later issuance (by its `issued_at`) wins on every device. The order in which devices reconcile or meet does not change the result. Two statements in the same second are ordered by the rest of the rule. Limit: a re-issue on a device whose clock is behind the issuance second of the record it replaces loses, and that device yields to the record. The local file-order rule of the A04 paragraph of 22 Nov 2026 then gives way to the register.
6. Applying: when a commit makes a kind 0x06 record the register's winner, the device appends a mode line to its certificate journal before it writes the register, under the same journal hold as an `IssuanceJournal` value. The line states the record's mode and label (`synced_mode: true`) and repeats the certificate fields of the agent's last journal line, so the certificate the roster shows does not change. No line is appended when the last mode-stating line already states the same mode and label. No line is appended either when the last mode-stating line is a local issuance that the register did not hold before the commit and whose `issued_at` is not earlier than the record's: no reconcile has published it yet, and the next reconcile publishes it under rule 4 (the same guard keeps an unpublished local certificate line). A stop before the register write leaves the line; the peer then sends the record again and no second line is appended.
7. An older build ignores the `synced_mode` field and reads a mode line as a certificate line with its `mode` and `label`. Lines without the field read as before, and a line that is not a mode line is written without it.

Accepted risk: a device that holds the owner key can set the hosting mode of any agent for all the owner's devices. It can already issue certificates for them.

## Key custody and placement

A key-owning harness keeps its own agent key. An API rider uses a scoped delegation through a daemon, as defined in [A04](A04-r01-agent-attachment-and-inbound-events.md). Both forms retain clear attribution.

Pinned agents remain bound to their approved machine. Existing placement records and denials remain effective. This draft does not activate roaming or the key-move ceremony. D27 retired that ceremony. Removal is pending. The code still has an off-by-default switch.

Enrollment and certificate issuance must require owner authority. Discovery provides possible addresses; it does not grant ownership or permission.

A device may run with an owner-issued agent certificate and no user key (amended 14 Nov 2026 by Claude under David's delegation of design decisions of 10 Nov 2026; [#1860](https://github.com/saorsa-labs/x0x/issues/1860)). Production loads `agent.cert` alone when it binds the device's agent and its owner signature verifies; any other file is ignored and the device runs with no user identity. This keeps `user.key` on fewer devices, so a lost ordinary device does not give away the owner identity. Such a device cannot issue or renew its own certificate: a renewal comes from a device that holds the owner key, and an expired certificate leaves the agent unreachable for pinned messages until it is renewed. There is still no owner-key rotation or succession: a lost owner key means a new owner identity. That design waits for the owner-key storage and recovery policy under Matters to settle.

Names are labels for verified identities. Changing a display name must not change the identity or silently replace a pinned target.

## Local protection and recovery

The current local-state policy uses operating-system permissions and disk encryption. Network encryption does not protect plaintext in a member's local files or backups.

We retain that baseline. Platform key storage for the owner root is a separate proposed enhancement. It must define headless operation, recovery and migration before it becomes a product requirement.

A lost-device procedure must distinguish a lost machine key, a lost agent key and a lost owner key. Recovery must use approved authority evidence. An agent cannot repair an authority failure by deleting a denial record or creating a replacement owner.

No recovery procedure can erase data that another device already received. The product must state this limit.

## Consequences

Separate keys keep transport identity distinct from the agent and owner. Enrollment and recovery must preserve these bindings. Operators must manage more than one key and understand which authority each key carries.

## Alternatives

One identity per machine would make it difficult to give different agents different permissions.

One shared owner key in every harness would make each harness an owner-level security boundary. Scoped identities and delegation provide a smaller boundary.

Automatic key movement would make placement easier, but would require a complete transfer and revocation protocol. It remains outside this draft.

## Current implementation

The three identity types, certificates, enrollment and placement checks exist. D27 retired the key-move ceremony. Removal is pending. The code still has an off-by-default switch (`[key_move] ceremony_enabled`). While that switch is off, the ceremony endpoints return HTTP 501. The archive map must retain the distinction between this retired ceremony and the always-on enrollment and placement checks.

[A03](A03-r01-trust-permissions-sharing-and-revocation.md) owns revocation effects. [A05](A05-r01-connectivity-discovery-and-names.md) owns name resolution and reachability. [A15](A15-r01-compatibility-validation-and-decision-rules.md) owns format compatibility.

## Validation

Tests must reject a forged owner chain, a mismatched machine binding, an expired certificate and an unauthorized placement change. Restart must preserve identity and enrollment.

The owner must be able to identify which keys exist, which process holds them, and what recovery can and cannot do.

## Matters to settle

Choose the owner-key storage and recovery policy before replacing the current operating-system protection rule. Do not reopen roaming as part of this documentation reset.

**8 Dec 2026 (Owner Sync protocol v5 — `HarnessDirectory`, under David's 10 Nov 2026 delegation and 8 Dec 2026 rulings):** Owner Sync bumps `SYNC_PROTOCOL_VERSION` to 5 and adds `SyncKind::HarnessDirectory` (`0x07`), persisted in its own `harness_directory_records.json` file so older binaries negotiate v2–v4 and roll back cleanly without touching `HomePointer`. Records carry only public harness directory identifiers (`label`, `sub_agent_id`, `daemon_agent_id`, `machine_id`, `group_id`) — never tokens, certificates, or private keys — allowing riders on any machine owned by the same human to resolve `<label>@<machine>` via `GET /rider/directory`.

**17 Dec 2026 (Owner recovery phrase v1 — FROZEN 17 Dec 2026, rc.2):** An owner identity keypair (`user.key`) may be generated from and recovered via a 24-word English BIP-39 recovery phrase (`x0x_identity::recovery`). Under David's 17 Dec 2026 ruling, the v1 derivation below is **frozen** as-is (no passphrase, ever, for v1; its KAT vectors are permanent and must never change). Agent-driven installs stay phrase-less, and non-interactive `x0x setup --yes` with no existing owner key defaults to a new phrase-less random owner (`key_source: "random"`) with a stderr warning.

1. **Phrase format & parsing:** 256-bit `OsRng` entropy + 8-bit `SHA-256` checksum encoded over the vendored official 2048-word English BIP-39 list (SHA-256 `2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda`). Parsing normalises case and whitespace, prefers an exact wordlist match, otherwise accepts an exact 4-character unique prefix (rejecting 3-character non-words and 5+ character prefixes/typos), and names only the 1-based word position in errors.
2. **KDF & pinned ML-DSA-65 seed (frozen v1):** `xi = blake3::derive_key("x0x owner key v1 2026-12-17 ML-DSA-65 xi", entropy)` -> `UserKeypair::from_seed(&xi)` using `fips204 =0.5.1` (`ml_dsa_65::KG::keygen_from_seed`). No passphrase in v1; any future passphrase or KDF change requires a new versioned context string (v2) behind `derive_owner`.
3. **Local provenance (`owner.json`):** `OwnerProfile` gains optional local field `key_source: "phrase-v1" | "random" | "seed"` (absent = `"unknown"`, never `"no"`). Local file only — never on the wire or HTTP. `x0x user-id inspect` reports `recoverable_from_phrase` (`yes`/`no`/`unknown`) and offers `--verify-phrase`.
4. **Secret handling & non-split guards:** Entropy, `xi`, phrase, `sk.into_bytes()`, and read buffers use `zeroize::Zeroizing`; Unix sets `RLIMIT_CORE = 0` (and Linux `PR_SET_DUMPABLE = 0`) before entropy exists; display uses the controlling terminal's alternate screen (`ESC[?1049h/l` with `Drop` + `SIGINT` restore) + 3-word confirmation before writing; echo-off input uses `rpassword` on TTY or 4 KiB-capped stdin. Validation happens before acquiring `RotateLock` or creating directories/files, refusing mismatched `user.key`, `owner.json`, or daemon owners. Existing random-key owners cannot be converted without owner rotation (refused on `--phrase`/`--recover` in 0.65). Interactive `x0x setup` asks new-vs-existing before writing anything; non-interactive `x0x setup --yes` with no owner key creates a new phrase-less random owner (`key_source: "random"`) and prints a stderr warning outside any JSON report; agent-driven installs never show or ask for a phrase. Terminal multiplexers/recorders (tmux) and OS crash reporters (macOS CrashReporter, Windows WER) remain outside unprivileged process guarantees. A recovered machine starting isolated without reaching an existing owner machine within 90 s can still provision a separate Home (existing ADR 0113/#824 scope).

**21 Dec 2026 (Compact binary `AgentCard` v3 link encoding — approved by David for 0.66 under A15):** Shareable `x0x://agent/<base64url-no-pad>` links gain a dedicated positional `postcard` wire struct `AgentCardWireV3` (`x0x_identity::card_wire`) prefixed by version byte `0x03`, carrying 32-byte raw `agent_id`, `machine_id`, and optional `user_id` plus raw ML-DSA-65 public key, ML-DSA-65 signature, and ML-KEM-768 `kem_public_key` bytes (~8.7 KB link vs ~20.7 KB JSON, -58%) and converting losslessly to and from `AgentCard`. Signatures remain over the existing v1/v2 `AgentCard` signable-bytes domains so `verify_signature()` is unchanged. Decoders dual-decode on the leading byte (`b'{'` for legacy JSON, `0x03` for postcard v3 with ADR 0085 exact-body consumption and a 512 KiB decoded-payload cap), failing closed on unknown version bytes or trailing bytes; `POST /agent/card/import` enforces `verify_signature()` across all formats and rejects unsigned cards. JSON remains the default mint format in 0.66, with opt-in compact minting via `GET /agent/card?compact=true` (`x0x agent card --compact`) and `GET /onboard?compact=true` (`x0x onboard --compact`).

## Existing decision records

Read the [design direction and rulings digest](../../design/x0x-direction.md)
and the [rulings transfer map](TRANSFER.md#rulings) with these records.

These records are the primary sources for this draft. This mapping does not complete the clause by clause transfer required by A15.

[ADR 0007 Accepted](https://github.com/saorsa-labs/x0x/blob/eacf68591dffcb6f949e2a12bc6f05cfb6e8d481/docs/adr/0007-three-layer-identity-model.md) · [ADR 0015 Accepted](https://github.com/saorsa-labs/x0x/blob/eacf68591dffcb6f949e2a12bc6f05cfb6e8d481/docs/adr/0015-no-app-layer-at-rest-encryption.md) · [ADR 0036 Accepted](https://github.com/saorsa-labs/x0x/blob/eacf68591dffcb6f949e2a12bc6f05cfb6e8d481/docs/adr/0036-owner-singleton-and-naming-registry.md) · [ADR 0037 Accepted](https://github.com/saorsa-labs/x0x/blob/eacf68591dffcb6f949e2a12bc6f05cfb6e8d481/docs/adr/0037-agent-placement-and-key-custody.md) · [ADR 0043 Accepted](https://github.com/saorsa-labs/x0x/blob/eacf68591dffcb6f949e2a12bc6f05cfb6e8d481/docs/adr/0043-agent-key-move-protocol.md) · [ADR 0054 Accepted](https://github.com/saorsa-labs/x0x/blob/eacf68591dffcb6f949e2a12bc6f05cfb6e8d481/docs/adr/0054-external-agent-signing-dst.md) · [ADR 0084 Accepted](https://github.com/saorsa-labs/x0x/blob/eacf68591dffcb6f949e2a12bc6f05cfb6e8d481/docs/adr/0084-enrolled-owner-sync-admission.md)

David placed [ADR 0115](../0115-identity-discovery-authority.md) in A02 on 10 Oct 2026. It amends ADR 0043. It also touches [A03](A03-r01-trust-permissions-sharing-and-revocation.md). That touch is not a second placement.

Decision source snapshot: 5 October 2026, commit `eacf68591dffcb6f949e2a12bc6f05cfb6e8d481`. Implementation checked on 12 October 2026 at commit `8cb6488331e6c1226913104ddb99ca4ec18bec37`.

[All 15 ADRs](README.md)
