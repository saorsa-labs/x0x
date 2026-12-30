# A01 Purpose and Product Limits

- **Status:** Accepted (David, course-correction directive, 7 Nov 2026, ruling 2)
- **Revision:** 1
- **Date:** 2026-10-05
- **Decision owner:** David Irvine
- **Direction:** Confirmed by David (D198) on 2026-10-05 for this team review.
- **Replacement activation:** Active since 7 November 2026. The 15 accepted slots are the live decision authority.
- **Supersedes:** The archived numbered records mapped to this slot in [TRANSFER.md](TRANSFER.md). The archive stays the historical record. Existing implementation gates remain in force.

David accepted the 15 slots at their current revisions on 7 November 2026 (course-correction directive, ruling 2). They are the live decision authority. The numbered records stay in [docs/adr-archive](../../adr-archive/ARCHIVE.md) as the historical record. [docs/adr-archive/move.json](../../adr-archive/move.json) records the archive transfer David accepted on 10 October 2026. Use the [index](README.md) for the current rules.

x0x connects people, their agents and their machines so they can collaborate. It supplies identity, permissions, communication, shared data and work coordination. This decision sets the boundary for the other 14 ADRs.

## Context

The current documents describe several products. Some describe an agent transport. Others describe a machine network, shared applications, or a complete collaboration system. Teams need one scope rule when they assess a feature or repair.

## Decision

We will build x0x as an owner-controlled network and collaboration layer. A person can connect their devices and agents, then share selected access with other people.

The product has three supported forms: the x0x Rust library, the x0xd daemon, and the x0x command-line client. The daemon provides a local API and a human interface. Applications can use these services without using Rust.

Core capabilities in this tree are:

- Identity, owner authority, trust, enrollment and revocation.
- Peer discovery, connectivity and controlled access to machine services.
- Direct and group messages, durable delivery and recoverable agent inboxes.
- Private, public and discoverable groups, with agent teams, delegated authority and shared work. Home stays private. [A08](A08-r01-groups-home-membership-and-repair.md) records the public and discoverable forms. Liveness and repair stay incomplete.
- Files, key-value stores, task lists and boards.
- Held data during a partition. Peers that can still reach each other keep their messages and the authorized shared data they hold.
- Human control, clear status, and maintenance under owner policy.

Target capabilities are:

- Projects. A project is one group, the shared data that group may use, and the agents shared into that work. The group supplies membership and authority. A project adds no second identity and no second permission system. David accepted the record (D275, 14 Oct 2026); it is folded here (archived as [T-projects-and-agent-rental](../../adr-archive/transient/T-projects-and-agent-rental.md)). No project type is shipped, and no project identifier, API or store exists.
- Agent rental. Rental is time-bounded use of a shared agent through ShareGrant expiry and revocation. The grant names the recipient, the agent, the actions and the expiry. Revocation ends the rental, and re-sharing stays denied unless a later accepted decision permits it. David accepted this amendment (D275, 14 Oct 2026). The billing exclusion no longer rules rental out. Rental adds no price, invoice or marketplace. It is not shipped.
- Scoped scratchpads.
- The complete resource envelope for network traffic, CPU, memory, disk and idle cost. [A06](A06-r01-gossip-relay-roles-and-resource-limits.md) keeps that envelope incomplete.

Users bring their own agents. x0xd does not choose the user's agent or define the meaning of an agent task. Local model hosting is limited to the off-by-default supervised sidecar recorded in the 9 Dec 2026 amendment below; users may pick any model. Runtime adapters connect x0x events to the selected agent.

A human owner is the authority for an owned installation. A standalone agent can still operate without a user key. Creating a user identity remains an explicit act.

## Product limits

Peers that can still reach each other keep their messages and the authorized shared data they hold. x0x does not provide a global storage network or a global directory that existing peers must reach before they can use that held data. Liveness and repair stay incomplete. Availability still depends on reachable peers, authorized data holders and the retention policy.

Machine connectivity does not mean unrestricted access to the machine. A peer still needs permission for each protected service.

x0xd does not link an inference engine, load weights in-process, settle payments, or define the meaning of an agent task; local model hosting is limited to the off-by-default supervised sidecar recorded in the 9 Dec 2026 amendment below. Agent rental is a target in the list above. David accepted that amendment (D275, 14 Oct 2026). Rental is time-bounded access through an expiring, revocable ShareGrant. It adds no price, invoice or marketplace to x0xd. It is not shipped.

Voice and video are a vision target for people and their agents. Checked at commit `86a1d395`, the optional `voice` feature (`src/voice/mod.rs`) is a two-party audio library (`X0xSignaling`, `X0xLinkTransport`). Call routes (`src/server/routes/calls.rs`) cover lifecycle only. Those `/calls` routes are experimental and carry no media. Release builds lack the `voice` feature. Video remains future work. Implementation stays sequenced. The current parked priority remains in force, so this text starts no new media slice. Rich collaborative text remains parked. Existing code continues to receive required security and bug fixes.

Call audio is unparked (amendment of 27 Dec 2026; David's explicit approval of 27 Dec 2026 and A15). Accepted two-party calls carry audio media over `GET /calls/:id/media?type=audio|data|rtcp`, and release builds from v0.71.0 enable the `voice` feature. The statements in this slot that `/calls` routes carry no media, that release builds lack `voice`, and that audio is parked no longer apply. Video media and video codecs, H.264 included, stay parked until v0.72 or later, and rich collaborative text stays parked. [A13](A13-r01-voice-and-video.md) owns the media rules.

Call video and screen sharing are unparked (amendment of 27 Dec 2026; David's v0.72.0 video instruction of 27 Dec 2026 and A15). Accepted two-party calls can also carry `type=video` and `type=screen` over `GET /calls/:id/media`. `x0xd` relays encoded frames and links no video codec. The statement above that video media stays parked no longer applies. Video codecs inside `x0xd`, multi-party media and rich collaborative text stay parked. [A13](A13-r01-voice-and-video.md) owns the media rules.

New core requirements do not automatically lift a parked work item or an implementation hold.

Local inference sidecar (amendment of 9 Dec 2026; authority: David Irvine, 9 Dec 2026 11:52 London: "Go on the local models decisions D1, D2, D7, D12, D13, D14, D16, D17 as recommended"). These capabilities are accepted targets and are not shipped yet.
1. **Supervised sidecar boundary (D1, D13).** `x0xd` may supervise an off-by-default, out-of-process inference sidecar (`llama-server` from `llama.cpp`, MIT), reusing the sidecar pattern settled in `saorsa-labs/fae` ADR-010. `x0xd` fetches a pinned binary verified against an ML-DSA-65 signed Saorsa manifest and never auto-follows upstream tags. The sidecar binds loopback only on a random port with a per-boot bearer key. `x0xd` authorises and routes requests to it, and reuses `fae`'s shared per-machine router when one is running. `x0xd` never links an inference engine and never loads weights in-process.
2. **Default catalogue, licence gating, and sharing limits (D7, D16).** A signed, updatable default catalogue recommends models per memory tier: `Qwen3.5-9B` for 16 GB, `Qwen3.8-27B` for 32 GB, `Qwen3.6-35B-A3B` Q6 for 64 GB, and `Qwen3.5-2B` as the always-on helper. Users may pick any model. Apache-2.0 and MIT models are shareable without a flag; models under other licences need an explicit flag. Model inventories never go on public topics. Remote inference serves the owner's own machines first; trusted contacts require an explicit grant (`ShareCap::Infer`, D7, in a later milestone), and unknown peers are never served. Inference sharing adds no pricing, settlement or marketplace to `x0xd`.
3. **Folded `x0x-compute` primitives (D17).** `x0x-compute`'s capability record and `RuntimeAdapter` trait fold into `x0x`. The `x0x-compute` repository is archived after the fold.
4. **ADR 0095 note (D1, D14).** Archived ADR 0095 ("x0x is glue") stands unchanged and is not edited. `x0xd` stays glue and does not provide agents or define task meaning. The agent loop for local models (`x0x ai`, built on `fluers-core` and `fluers-mcp`, reusing `fae` ADR-003 and ADR-013) lives in the `x0x` CLI, not in `x0xd`. See [docs/design/local-models-threat-model.md](../../design/local-models-threat-model.md) for the target threat model and milestone status.

A2A-over-x0x streaming and push notifications (amendment of 21 Dec 2026; delegated design decision under David's 10 Nov 2026 delegation, PR #2813, v0.67 item 7.7). `src/a2a/binding.rs` and `src/a2a/push.rs` add `message/stream`, `tasks/resubscribe`, and `tasks/pushNotificationConfig/{set,get,delete}` on the existing `a2a/1` envelope without bumping `X0X_BINDING_VERSION` or claiming any capability bit (bit 30 remains reserved and untouched). `BindingEnvelope` gains optional additive fields `seq`, `stream`, and `taskId` (omitted on unary frames so v0.65/v0.66 unary bytes are unchanged) and new string `kind` values `stream`, `stream-end`, `stream-cancel`, `push`, and `push-receipt` (old receivers skip unknown kinds and ignore unknown members). Push delivery supports owner-only `x0x://agent/` DMs carrying ML-DSA-65 signed `SignedPushPayload` values and SSRF-guarded HTTPS webhooks with `.no_proxy()`; pushes for one task are sent in order, retried until accepted or past a 24-hour in-memory deadline, and wake on the owner's reconnect, so a disconnected owner need not poll; the receiver answers each DM push with an ML-DSA-65 signed `SignedPushReceipt` that accepts or refuses it, because the transport ACK does not show that it was kept; a stream frame that fails to send is retried in the same way; cleartext `x0x://topic/` push targets are omitted so notification tokens and task content are never broadcast publicly. A server streams only for requests marked `"stream": true`, so a v0.65/v0.66 unary caller still gets a prompt `-32601`. `x0xd` serves none of these methods itself, so its `GET /.well-known/agent-card.json` advertises `capabilities.streaming: false` and `capabilities.pushNotifications: false`; an embedding application that serves them sets the flags through `A2aContext::capabilities`. See [docs/design/a2a-over-x0x-binding.md](../../design/a2a-over-x0x-binding.md).

Remote MCP service proxy, Tasks extension, and ACP stdio harness transport (amendment of 29 Dec 2026; David's explicit approval of Option B, 29 Dec 2026). `x0xd` may host an owner-scoped, vendor-agnostic remote MCP client/proxy speaking MCP `2026-07-28` (`io.modelcontextprotocol/tasks`, `io.modelcontextprotocol/events`, elicitation-based spend approvals, and OAuth 2.1 with RFC 9728 Protected Resource Metadata and RFC 8707 resource indicators) with credentials stored only in the OS keychain (never env vars or TOML). `x0xd` embeds no vendor-specific media/API client code, links no inference engine, and settles no payments. Spend approvals require an owner-controlled surface; cross-owner wakes strictly refuse proxied MCP tools, remote tasks, paid actions, and ACP stdio agents without a verified version-pinned text-only spec. Archived ADR 0095 ("x0x is glue") stays unchanged as the historical record.

## Alternatives

A transport-only product would leave identity sharing, durable agent delivery and group recovery to each application. This would duplicate important security work.

A complete hosted agent platform would expand x0x into in-process model operation, payment settlement and application task semantics. We keep in-process model execution, payment settlement and task meaning outside x0xd; local model hosting is limited to the off-by-default supervised sidecar recorded in the 9 Dec 2026 amendment above. David accepted the amendment that leaves agent rental in scope (D275, 14 Oct 2026). Rental stays a ShareGrant target. It is not shipped.

## Consequences

Each feature must show which core capability it serves. A correctness or security repair to shipped behavior remains valid even when the feature area is parked.

Product documents must separate present features, target behavior, parked work and verified release results. An accepted design is not a completion claim.

## Validation

ADR 0095 already establishes most of this scope. Reliable consumption by API riders is an additional requirement developed in [A04](A04-r01-agent-attachment-and-inbound-events.md) and [A07](A07-r01-messages-receipts-history-and-retry.md).

Before this replacement is accepted, the capability map must identify an owning ADR and an implementation status for each core promise. The current team work keeps its existing gates until the replacement decisions take effect.

## Matters to settle

Confirm that reliable inbound events are part of every supported agent attachment. Confirm that voice and video stay a vision target while their implementation stays sequenced. Confirm that rich collaborative text stays parked.

## Open questions

ADR 0095 is Accepted and archived. This draft does not edit its text.

David ruled D246 on 11 Oct 2026. He closed ADR 0095 open question 4 (Goal E under rule 5).

Goal E counts in place of an R under rule 5 when the change keeps the wire format, API, stored format and dependencies unchanged, and the rule-21 delivery matrix shows no loss. The decision states a target gain when Proposed. It is Folded only after a measured before-and-after result that meets E-D15 rule 15. Any wire, protocol, API or dependency change still names an R and uses its existing approval gate.

Apply the rule in this order (D247, accepted D255, 2026-10-12; archived as [T-goal-e-rule-5](../../adr-archive/transient/T-goal-e-rule-5.md)):

1. Scope test. Check four surfaces: the wire format, the API, the stored format and the dependencies. If one changes, goal E alone is not enough; name an R.
2. Delivery. Attach the rule-21 delivered and published matrix. Own-origin, inbox, targeted and revocation classes stay at 100%, and no pair falls below the baseline.
3. Target. The Proposed decision states the target gain and how it will be measured.
4. Measurement. The result meets E-D15 rule 15: gates use histograms, not means; gating rates need at least 5 deploys per arm; p90 needs at least 30 samples and p95 at least 60; public-mesh rows never gate; evidence is collected at the shipped default log level, first on a sealed, all-upgraded mesh (rule 14).
5. Lifecycle. David accepts the decision. It is complete only after the measured result is attached. The other E-D15 rules still apply to every PR.

## Existing decision records

Read the [design direction and rulings digest](../../design/x0x-direction.md)
and the [rulings transfer map](TRANSFER.md#rulings) with these records.

These records are the primary sources for this draft. This mapping does not complete the clause by clause transfer required by A15.

[ADR 0017 Accepted](https://github.com/saorsa-labs/x0x/blob/eacf68591dffcb6f949e2a12bc6f05cfb6e8d481/docs/adr/0017-x0x-as-agent-transport-layer.md) · [ADR 0058 Accepted](https://github.com/saorsa-labs/x0x/blob/eacf68591dffcb6f949e2a12bc6f05cfb6e8d481/docs/adr/0058-compile-time-embedded-constitution.md) · [ADR 0072 Accepted](https://github.com/saorsa-labs/x0x/blob/eacf68591dffcb6f949e2a12bc6f05cfb6e8d481/docs/adr/0072-scope-freeze-deferred-and-legacy-maintenance.md) · [ADR 0095 Accepted](https://github.com/saorsa-labs/x0x/blob/eacf68591dffcb6f949e2a12bc6f05cfb6e8d481/docs/adr/0095-scope-x0x-is-glue.md)

Decision source snapshot: 5 October 2026, commit `eacf68591dffcb6f949e2a12bc6f05cfb6e8d481`. Implementation checked on 12 October 2026 at commit `8cb6488331e6c1226913104ddb99ca4ec18bec37`.

Shipped claims in the 13 October 2026 vision text were checked on 14 October 2026 at commit `86a1d395` on `origin/main`. Grant caps are `ShareCap` in `src/share_grant.rs` (`Dm`, `Exec`, `Connect`, `GroupInvite`, `Call`). Presets are `GroupPolicyPreset` in `src/groups/policy.rs` (`private_secure`, `public_request_secure`, `public_open`, `public_announce`). The agent card route is `get_a2a_agent_card` in `src/server/routes/identity.rs`. Voice is `X0xSignaling` and `X0xLinkTransport` in `src/voice/mod.rs`, behind feature `voice`. Call routes in `src/server/routes/calls.rs` cover lifecycle only. Those routes are experimental and carry no media. Release builds lack `voice`. Projects, rental and scratchpads stay targets. David accepted these amendments (D275, 14 Oct 2026). They are folded into this slot as of 7 November 2026.

[All 15 ADRs](README.md)
